package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/moexx399/vaultctx/internal/shell"
)

// exitCodeError makes main exit with a child command's exit status.
type exitCodeError struct{ code int }

func (e *exitCodeError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// execCmd implements 'vaultctx exec NAME [--] CMD [ARGS...]': it runs CMD with
// NAME's environment, logging in first if needed, without changing the
// current or previous context.
func (a *app) execCmd(ctx context.Context, args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errUsage
	}
	name, argv := args[0], args[1:]
	if len(argv) > 0 && argv[0] == "--" {
		argv = argv[1:]
	}
	if len(argv) == 0 {
		return errUsage
	}
	// Capture the environment before newClient strips VAULT_* from it.
	environ := os.Environ()
	_, _, c, err := a.resolve(name)
	if err != nil {
		return err
	}
	if _, err := a.ensureToken(ctx, c, false); err != nil {
		return err
	}
	vars, err := a.envVars(c)
	if err != nil {
		return err
	}

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = execEnv(environ, vars)
	cmd.Stdin = os.Stdin
	cmd.Stdout = a.out
	cmd.Stderr = a.errw
	// Interrupts reach the child directly (same process group); main's
	// signal.NotifyContext keeps vaultctx alive until the child exits.
	err = cmd.Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ExitCode()
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			code = 128 + int(ws.Signal())
		}
		if code <= 0 {
			code = 1
		}
		return &exitCodeError{code: code}
	}
	return err
}

// execEnv returns environ with every variable vaultctx manages (and the
// other VAULT_* settings that would override a context) replaced by vars.
// The shell-init wrapper's variables are dropped so a nested vaultctx does
// not write into the caller's env file.
func execEnv(environ []string, vars map[string]string) []string {
	drop := slices.Concat(shell.Vars, vaultClientEnv, []string{"VAULTCTX_ENV_FILE", "VAULTCTX_SHELL"})
	env := make([]string, 0, len(environ)+len(vars))
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		if !slices.ContainsFunc(drop, func(d string) bool { return envKeyEqual(k, d) }) {
			env = append(env, kv)
		}
	}
	for _, k := range shell.Vars {
		if v := vars[k]; v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func envKeyEqual(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
