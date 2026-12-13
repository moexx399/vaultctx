package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

const (
	editValid   = "# my contexts\ncontexts:\n  - name: dev # local\n    address: http://127.0.0.1:8200\n    auth: {method: token}\n"
	editValid2  = "contexts:\n  - name: dev\n    address: http://dev:8200\n    auth: {method: token}\n"
	editInvalid = "contexts:\n  - name: dev\n    auth: {method: token}\n"
)

// editFixture is a fake editor: round N copies $dir/editN.yaml over the file
// being edited, after saving what it was given to $dir/seenN.yaml, its
// arguments to $dir/argsN and the file's mode to $dir/lsN.
type editFixture struct {
	t      *testing.T
	dir    string
	editor string
	a      *app
	errw   *bytes.Buffer
}

func newEditFixture(t *testing.T, rounds ...string) *editFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake editor is a shell script")
	}
	dir := t.TempDir()
	for i, content := range rounds {
		if err := os.WriteFile(filepath.Join(dir, "edit"+strconv.Itoa(i+1)+".yaml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	editor := filepath.Join(dir, "editor")
	script := `#!/bin/sh
d='` + dir + `'
n=$(cat "$d/count" 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" > "$d/count"
for f; do :; done
printf '%s\n' "$@" > "$d/args$n"
ls -l "$f" > "$d/ls$n"
cp "$f" "$d/seen$n.yaml"
[ -f "$d/edit$n.yaml" ] || exit 3
cp "$d/edit$n.yaml" "$f"
`
	if err := os.WriteFile(editor, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", editor)
	t.Setenv("VAULTCTX_CONTEXT", "")
	t.Setenv("VAULTCTX_ENV_FILE", "")
	setEditPrompt(t, false, "")
	errw := &bytes.Buffer{}
	return &editFixture{
		t: t, dir: dir, editor: editor, errw: errw,
		a: &app{st: &store.Store{Dir: filepath.Join(t.TempDir(), "home")}, out: &bytes.Buffer{}, errw: errw, now: time.Now},
	}
}

func setEditPrompt(t *testing.T, interactive bool, answers string) {
	oldIn, oldInteractive := editStdin, editInteractive
	editStdin = strings.NewReader(answers)
	editInteractive = func() bool { return interactive }
	t.Cleanup(func() { editStdin, editInteractive = oldIn, oldInteractive })
}

func (f *editFixture) run() error {
	return f.a.run(context.Background(), []string{"edit"})
}

func (f *editFixture) read(name string) string {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, name))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

func (f *editFixture) writeConfig(content string) {
	f.t.Helper()
	if err := os.MkdirAll(f.a.st.Dir, 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(f.a.st.ConfigPath(), []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *editFixture) config() string {
	f.t.Helper()
	b, err := os.ReadFile(f.a.st.ConfigPath())
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

// assertNoLeftovers checks the temporary copy was removed.
func (f *editFixture) assertNoLeftovers() {
	f.t.Helper()
	entries, _ := os.ReadDir(f.a.st.Dir)
	for _, e := range entries {
		if e.Name() != "config.yaml" && e.Name() != ".lock" {
			f.t.Errorf("leftover file %s in store dir", e.Name())
		}
	}
}

func TestEditSavesValidConfigVerbatim(t *testing.T) {
	f := newEditFixture(t, editValid)
	f.writeConfig(editValid2)

	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if got := f.config(); got != editValid {
		t.Errorf("config.yaml = %q, want edited content with comments", got)
	}
	if got := f.read("seen1.yaml"); got != editValid2 {
		t.Errorf("editor was given %q, want the current config", got)
	}
	if ls := f.read("ls1"); !strings.HasPrefix(ls, "-rw-------") {
		t.Errorf("temp file mode: %s", ls)
	}
	if args := f.read("args1"); !strings.HasPrefix(args, f.a.st.Dir+string(filepath.Separator)) {
		t.Errorf("temp file not in store dir: %s", args)
	}
	if !strings.Contains(f.errw.String(), "Updated ") {
		t.Errorf("stderr:\n%s", f.errw)
	}
	f.assertNoLeftovers()
}

func TestEditCreatesConfigFromTemplate(t *testing.T) {
	f := newEditFixture(t, editValid)

	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if got := f.read("seen1.yaml"); got != configTemplate {
		t.Errorf("editor was given %q, want the template", got)
	}
	if got := f.config(); got != editValid {
		t.Errorf("config.yaml = %q", got)
	}
	info, err := os.Stat(f.a.st.ConfigPath())
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("config.yaml mode = %v, %v", info.Mode().Perm(), err)
	}
	if !strings.Contains(f.errw.String(), "Created ") {
		t.Errorf("stderr:\n%s", f.errw)
	}
	// The template itself must be a valid (empty) config.
	if cfg, err := store.ParseConfig([]byte(configTemplate)); err != nil || len(cfg.Contexts) != 0 {
		t.Errorf("template: %v, %v", cfg, err)
	}
}

func TestEditNoChanges(t *testing.T) {
	f := newEditFixture(t, editValid2)
	f.writeConfig(editValid2)
	before, _ := os.Stat(f.a.st.ConfigPath())

	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.errw.String(), "No changes.") {
		t.Errorf("stderr:\n%s", f.errw)
	}
	after, _ := os.Stat(f.a.st.ConfigPath())
	if !os.SameFile(before, after) {
		t.Error("config.yaml was rewritten")
	}
	f.assertNoLeftovers()

	// An untouched template doesn't create config.yaml.
	g := newEditFixture(t, configTemplate)
	if err := g.run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(g.a.st.ConfigPath()); !os.IsNotExist(err) {
		t.Errorf("config.yaml created from an unchanged template: %v", err)
	}
}

func TestEditInvalidNonInteractiveFails(t *testing.T) {
	for name, content := range map[string]string{
		"missing address": editInvalid,
		"bad yaml":        "contexts: [\n",
		"reserved name":   "contexts:\n  - {name: edit, address: x, auth: {method: token}}\n",
		"duplicate":       "contexts:\n  - {name: a, address: x, auth: {method: token}}\n  - {name: a, address: y, auth: {method: token}}\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := newEditFixture(t, content)
			f.writeConfig(editValid2)

			err := f.run()
			if err == nil || !strings.Contains(err.Error(), "not changed") {
				t.Fatalf("err = %v", err)
			}
			if got := f.config(); got != editValid2 {
				t.Errorf("config.yaml changed to %q", got)
			}
			if !strings.Contains(f.errw.String(), "error: invalid config:") || strings.Contains(f.errw.String(), "Edit again?") {
				t.Errorf("stderr:\n%s", f.errw)
			}
			f.assertNoLeftovers()
		})
	}
}

func TestEditInvalidInteractiveRetries(t *testing.T) {
	f := newEditFixture(t, editInvalid, editValid)
	f.writeConfig(editValid2)
	setEditPrompt(t, true, "\n")

	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if got := f.read("seen2.yaml"); got != editInvalid {
		t.Errorf("second round was given %q, want the invalid edit back", got)
	}
	if got := f.config(); got != editValid {
		t.Errorf("config.yaml = %q", got)
	}
	if strings.Count(f.errw.String(), "Edit again? [Y/n]") != 1 {
		t.Errorf("stderr:\n%s", f.errw)
	}
}

func TestEditInvalidInteractiveDeclined(t *testing.T) {
	for _, answers := range []string{"n\n", "no\n", ""} {
		f := newEditFixture(t, editInvalid, editValid)
		f.writeConfig(editValid2)
		setEditPrompt(t, true, answers)

		if err := f.run(); err == nil {
			t.Errorf("answers %q: expected error", answers)
		}
		if got := f.config(); got != editValid2 {
			t.Errorf("answers %q: config.yaml changed to %q", answers, got)
		}
		if _, err := os.Stat(filepath.Join(f.dir, "count")); err != nil || f.read("count") != "1\n" {
			t.Errorf("answers %q: editor ran again", answers)
		}
	}
}

func TestEditEditorFailure(t *testing.T) {
	f := newEditFixture(t) // no edit1.yaml: the editor exits 3
	f.writeConfig(editValid2)
	if err := f.run(); err == nil || !strings.Contains(err.Error(), "editor") {
		t.Fatalf("err = %v", err)
	}
	if got := f.config(); got != editValid2 {
		t.Errorf("config.yaml changed to %q", got)
	}
	f.assertNoLeftovers()
}

func TestEditorCommand(t *testing.T) {
	f := newEditFixture(t, editValid)
	// $EDITOR is split on whitespace so flags reach the editor.
	t.Setenv("EDITOR", f.editor+" --wait  -n")
	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(f.read("args1")), "\n")
	if len(args) != 3 || args[0] != "--wait" || args[1] != "-n" {
		t.Errorf("editor args = %q", args)
	}

	// $VISUAL wins over $EDITOR.
	t.Setenv("VISUAL", "my-visual -f")
	t.Setenv("EDITOR", "my-editor")
	if got := editorCommand(); strings.Join(got, " ") != "my-visual -f" {
		t.Errorf("editorCommand = %q", got)
	}
	t.Setenv("VISUAL", " ")
	if got := editorCommand(); strings.Join(got, " ") != "my-editor" {
		t.Errorf("editorCommand = %q", got)
	}
	t.Setenv("EDITOR", "")
	if got := editorCommand(); len(got) != 1 || got[0] != "vi" {
		t.Errorf("editorCommand fallback = %q", got)
	}
}

func TestEditRefreshesActiveEnv(t *testing.T) {
	f := newEditFixture(t, editValid2)
	f.writeConfig(editValid)
	if err := f.a.st.SaveState(&store.State{Current: "dev"}); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(t.TempDir(), "env")
	t.Setenv("VAULTCTX_ENV_FILE", envFile)

	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	env, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(env), "export VAULT_ADDR='http://dev:8200';") {
		t.Errorf("env file:\n%s", env)
	}
}

func TestEditRejectsArgs(t *testing.T) {
	f := newEditFixture(t)
	if err := f.a.run(context.Background(), []string{"edit", "dev"}); err != errUsage {
		t.Errorf("err = %v, want usage", err)
	}
}
