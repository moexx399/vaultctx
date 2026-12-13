package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/moexx399/vaultctx/internal/store"
)

// configTemplate seeds 'vaultctx edit' when config.yaml does not exist yet.
const configTemplate = `# vaultctx contexts. Run 'vaultctx add -h' or see the README for every field.
contexts:
#  - name: prod
#    address: https://vault.example.com
#    namespace: admin/team-a        # Vault Enterprise / HCP
#    auth:
#      method: oidc                 # token, userpass, ldap, okta, radius, oidc, azure, ...
#      role: engineer
`

// Hooks for tests: where 'Edit again?' answers come from and whether to ask.
var (
	editStdin       io.Reader = os.Stdin
	editInteractive           = func() bool { return isTerminal(os.Stdin) }
)

// editorCommand returns $VISUAL, then $EDITOR, split on whitespace, falling
// back to vi (notepad on Windows).
func editorCommand() []string {
	for _, k := range []string{"VISUAL", "EDITOR"} {
		if f := strings.Fields(os.Getenv(k)); len(f) > 0 {
			return f
		}
	}
	if runtime.GOOS == "windows" {
		return []string{"notepad"}
	}
	return []string{"vi"}
}

// edit opens a copy of config.yaml in the user's editor and replaces the
// real file only if the result parses and validates.
func (a *app) edit(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return errUsage
	}
	path := a.st.ConfigPath()
	orig, err := os.ReadFile(path)
	exists := err == nil
	if errors.Is(err, os.ErrNotExist) {
		orig = []byte(configTemplate)
	} else if err != nil {
		return err
	}

	// Keep the working copy next to config.yaml (owner-only) rather than in
	// a shared temp directory: it may contain secrets in auth params.
	if err := os.MkdirAll(a.st.Dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(a.st.Dir, ".config-edit-*.yaml")
	if err != nil {
		return err
	}
	tmp := f.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		f.Close()
		return err
	}
	if _, err := f.Write(orig); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	answers := bufio.NewReader(editStdin)
	for {
		if err := runEditor(ctx, tmp); err != nil {
			return err
		}
		data, err := os.ReadFile(tmp)
		if err != nil {
			return err
		}
		if bytes.Equal(data, orig) {
			fmt.Fprintln(a.errw, "No changes.")
			return nil
		}
		cfg, err := store.ParseConfig(data)
		if err == nil {
			if err := a.locked(func() error {
				// Don't overwrite changes another vaultctx (e.g. add or
				// rename) made while the editor was open.
				cur, err := os.ReadFile(path)
				if errors.Is(err, os.ErrNotExist) {
					cur, err = nil, nil
					if !exists {
						cur = orig
					}
				}
				if err != nil {
					return err
				}
				if !bytes.Equal(cur, orig) {
					keepTmp = true
					return fmt.Errorf("%s changed while you were editing; not saved (your edits are in %s)", path, tmp)
				}
				return a.st.SaveConfigData(data)
			}); err != nil {
				return err
			}
			if exists {
				fmt.Fprintf(a.errw, "Updated %s.\n", path)
			} else {
				fmt.Fprintf(a.errw, "Created %s.\n", path)
			}
			return a.refreshActiveEnv(cfg)
		}
		fmt.Fprintf(a.errw, "error: invalid config: %v\n", err)
		if !editInteractive() {
			return fmt.Errorf("%s not changed", path)
		}
		fmt.Fprint(a.errw, "Edit again? [Y/n] ")
		line, rerr := answers.ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "", "y", "yes":
			if rerr != nil && line == "" {
				return fmt.Errorf("%s not changed", path)
			}
		default:
			return fmt.Errorf("%s not changed", path)
		}
	}
}

func runEditor(ctx context.Context, path string) error {
	argv := editorCommand()
	cmd := exec.CommandContext(ctx, argv[0], append(argv[1:], path)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("editor %s: %w", strings.Join(argv, " "), err)
	}
	return nil
}

// refreshActiveEnv re-exports the active context after an edit, so a changed
// address or namespace reaches the shell (or is unset if it was removed).
func (a *app) refreshActiveEnv(cfg *store.Config) error {
	st, err := a.st.LoadState()
	if err != nil {
		return err
	}
	// Unlike active(), don't fall back from a $VAULTCTX_CONTEXT that the edit
	// removed: that shell's context is gone, so its environment is unset.
	name := os.Getenv("VAULTCTX_CONTEXT")
	if name == "" {
		name = st.Current
	}
	if name == "" {
		return nil
	}
	c, _ := cfg.Find(name)
	return a.exportEnv(c)
}
