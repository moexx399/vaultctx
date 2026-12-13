package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

// newPreviousTestApp returns an app with token contexts a, b and c (all with
// cached tokens that a fake Vault accepts), state current=a previous=c, and
// the shell-init wrapper's env file set up. It returns the env file path.
func newPreviousTestApp(t *testing.T) (*app, string) {
	t.Helper()
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":{"ttl":0}}`))
	}))
	t.Cleanup(vault.Close)

	st := &store.Store{Dir: t.TempDir()}
	cfg := &store.Config{}
	for _, n := range []string{"a", "b", "c"} {
		cfg.Contexts = append(cfg.Contexts, store.Context{Name: n, Address: vault.URL, Auth: store.Auth{Method: "token"}})
		if err := st.SaveToken(n, store.NewToken("hvs."+n, 0, time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveState(&store.State{Current: "a", Previous: "c"}); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(t.TempDir(), "env")
	t.Setenv("VAULTCTX_ENV_FILE", envFile)
	t.Setenv("VAULTCTX_SHELL", "bash")
	t.Setenv("VAULTCTX_CONTEXT", "a")
	t.Setenv("VAULTCTX_PREVIOUS", "")
	return &app{st: st, out: &bytes.Buffer{}, errw: &bytes.Buffer{}, now: time.Now}, envFile
}

func readEnvFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}

func currentContext(t *testing.T, a *app) string {
	t.Helper()
	st, err := a.st.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	return st.Current
}

func TestSwitchPreviousPrefersShellPrevious(t *testing.T) {
	a, _ := newPreviousTestApp(t)
	t.Setenv("VAULTCTX_PREVIOUS", "b")
	if err := a.switchPrevious(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := currentContext(t, a); got != "b" {
		t.Errorf("switched to %q, want this shell's previous b", got)
	}
}

func TestSwitchPreviousFallsBackToState(t *testing.T) {
	a, _ := newPreviousTestApp(t)
	t.Setenv("VAULTCTX_PREVIOUS", "gone")
	if err := a.switchPrevious(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := currentContext(t, a); got != "c" {
		t.Errorf("switched to %q, want state's previous c", got)
	}
}

func TestSwitchExportsPrevious(t *testing.T) {
	a, envFile := newPreviousTestApp(t)
	if err := a.switchTo(context.Background(), "b"); err != nil {
		t.Fatal(err)
	}
	env := readEnvFile(t, envFile)
	for _, want := range []string{"export VAULTCTX_CONTEXT='b';", "export VAULTCTX_PREVIOUS='a';"} {
		if !strings.Contains(env, want) {
			t.Errorf("env file missing %q:\n%s", want, env)
		}
	}
}

func TestSwitchToSameContextKeepsPrevious(t *testing.T) {
	a, envFile := newPreviousTestApp(t)
	t.Setenv("VAULTCTX_PREVIOUS", "b")
	if err := a.switchTo(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	if env := readEnvFile(t, envFile); strings.Contains(env, "VAULTCTX_PREVIOUS") {
		t.Errorf("switching to the active context touched VAULTCTX_PREVIOUS:\n%s", env)
	}
}

func TestRenameUpdatesShellPrevious(t *testing.T) {
	a, envFile := newPreviousTestApp(t)
	t.Setenv("VAULTCTX_PREVIOUS", "b")
	if err := a.rename("b", "bb"); err != nil {
		t.Fatal(err)
	}
	env := readEnvFile(t, envFile)
	if !strings.Contains(env, "export VAULTCTX_PREVIOUS='bb';") {
		t.Errorf("env file does not rename VAULTCTX_PREVIOUS:\n%s", env)
	}
	// b was not active, so the context variables must be left alone.
	if strings.Contains(env, "VAULTCTX_CONTEXT") {
		t.Errorf("env file touches VAULTCTX_CONTEXT:\n%s", env)
	}
}

func TestDeleteClearsShellPrevious(t *testing.T) {
	a, envFile := newPreviousTestApp(t)
	t.Setenv("VAULTCTX_PREVIOUS", "b")
	if err := a.delete([]string{"b"}); err != nil {
		t.Fatal(err)
	}
	if env := readEnvFile(t, envFile); !strings.Contains(env, "unset VAULTCTX_PREVIOUS;") {
		t.Errorf("env file does not unset VAULTCTX_PREVIOUS:\n%s", env)
	}
}

func TestEnvLeavesShellPreviousAlone(t *testing.T) {
	a, _ := newPreviousTestApp(t)
	if err := a.env(nil); err != nil {
		t.Fatal(err)
	}
	if out := a.out.(*bytes.Buffer).String(); strings.Contains(out, "VAULTCTX_PREVIOUS") {
		t.Errorf("vaultctx env touches VAULTCTX_PREVIOUS:\n%s", out)
	}
}
