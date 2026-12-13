package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

// newDeleteRenameApp returns an app backed by a temporary store holding the named
// token-auth contexts, each with a cached token, with current set to the
// first name.
func newDeleteRenameApp(t *testing.T, names ...string) *app {
	t.Helper()
	t.Setenv("VAULTCTX_CONTEXT", "")
	t.Setenv("VAULTCTX_ENV_FILE", "")
	st := &store.Store{Dir: t.TempDir()}
	cfg := &store.Config{}
	for _, n := range names {
		cfg.Contexts = append(cfg.Contexts, store.Context{
			Name: n, Address: "https://" + n + ".example.com", Auth: store.Auth{Method: "token"},
		})
		if err := st.SaveToken(n, store.NewToken("hvs."+n, 0, time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	state := &store.State{}
	if len(names) > 0 {
		state.Current = names[0]
	}
	if err := st.SaveState(state); err != nil {
		t.Fatal(err)
	}
	return &app{st: st, out: &bytes.Buffer{}, errw: &bytes.Buffer{}, now: time.Now}
}

func contextNames(t *testing.T, a *app) []string {
	t.Helper()
	cfg, err := a.st.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Names()
}

func hasToken(t *testing.T, a *app, name string) bool {
	t.Helper()
	tok, err := a.st.LoadToken(name)
	if err != nil {
		t.Fatal(err)
	}
	return tok != nil
}

func TestDeleteUnknownNameChangesNothing(t *testing.T) {
	a := newDeleteRenameApp(t, "a", "b")
	if err := a.delete([]string{"a", "missing"}); err == nil {
		t.Fatal("expected error for unknown context")
	}
	if got := contextNames(t, a); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("contexts = %v, want [a b]", got)
	}
	if !hasToken(t, a, "a") {
		t.Error("token for a was deleted although the command failed")
	}
}

func TestDeleteDuplicateNames(t *testing.T) {
	a := newDeleteRenameApp(t, "a", "b")
	if err := a.delete([]string{"a", "a", "."}); err != nil {
		t.Fatal(err)
	}
	if got := contextNames(t, a); !slices.Equal(got, []string{"b"}) {
		t.Errorf("contexts = %v, want [b]", got)
	}
	if hasToken(t, a, "a") {
		t.Error("token for a was not deleted")
	}
	if !hasToken(t, a, "b") {
		t.Error("token for b was deleted")
	}
	state, err := a.st.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Current != "" {
		t.Errorf("current = %q, want empty", state.Current)
	}
}

func TestDeleteDotWithoutCurrent(t *testing.T) {
	a := newDeleteRenameApp(t, "a")
	if err := a.st.SaveState(&store.State{}); err != nil {
		t.Fatal(err)
	}
	if err := a.delete([]string{"a", "."}); err == nil {
		t.Fatal("expected error for '.' without a current context")
	}
	if !hasToken(t, a, "a") || len(contextNames(t, a)) != 1 {
		t.Error("delete changed state although it failed")
	}
}

func TestRenameTokenFailureLeavesConfig(t *testing.T) {
	a := newDeleteRenameApp(t, "a")
	// A non-empty directory where the new token file would go makes the
	// token move fail.
	if err := os.MkdirAll(filepath.Join(a.st.Dir, "tokens", "b.json", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := a.rename("a", "b"); err == nil {
		t.Fatal("expected rename to fail")
	}
	if got := contextNames(t, a); !slices.Equal(got, []string{"a"}) {
		t.Errorf("contexts = %v, want [a]", got)
	}
	if !hasToken(t, a, "a") {
		t.Error("token for a is gone")
	}
}

func TestRenameRollsBackTokenWhenConfigSaveFails(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions enforced")
	}
	a := newDeleteRenameApp(t, "a")
	// Writable tokens dir, read-only store dir: the token moves but the
	// config cannot be rewritten.
	if err := os.Chmod(a.st.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(a.st.Dir, 0o700) })
	if err := a.rename("a", "b"); err == nil {
		t.Fatal("expected rename to fail")
	}
	if !hasToken(t, a, "a") || hasToken(t, a, "b") {
		t.Error("token was not moved back to a")
	}
	if got := contextNames(t, a); !slices.Equal(got, []string{"a"}) {
		t.Errorf("contexts = %v, want [a]", got)
	}
}

func TestRenameMovesTokenAndState(t *testing.T) {
	a := newDeleteRenameApp(t, "a")
	if err := a.rename(".", "b"); err != nil {
		t.Fatal(err)
	}
	if got := contextNames(t, a); !slices.Equal(got, []string{"b"}) {
		t.Errorf("contexts = %v, want [b]", got)
	}
	if hasToken(t, a, "a") || !hasToken(t, a, "b") {
		t.Error("token not moved to b")
	}
	state, _ := a.st.LoadState()
	if state.Current != "b" {
		t.Errorf("current = %q, want b", state.Current)
	}
}
