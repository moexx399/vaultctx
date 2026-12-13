package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

// execTestApp returns an app with a "dev" context pointing at a fake Vault
// that accepts its cached token, and "prod" as the current context.
func execTestApp(t *testing.T) (*app, *bytes.Buffer) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/token/lookup-self" || r.Header.Get("X-Vault-Token") != "s.dev" {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":{"ttl":3600}}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("VAULTCTX_ENV_FILE", "")
	t.Setenv("VAULTCTX_CONTEXT", "")

	var out bytes.Buffer
	a := &app{st: &store.Store{Dir: t.TempDir()}, out: &out, errw: &bytes.Buffer{}, now: time.Now}
	cfg := &store.Config{Contexts: []store.Context{
		{Name: "dev", Address: srv.URL, Auth: store.Auth{Method: "token"}},
		{Name: "prod", Address: "https://prod.invalid", Namespace: "admin", Auth: store.Auth{Method: "token"}},
	}}
	if err := a.st.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if err := a.st.SaveState(&store.State{Current: "prod"}); err != nil {
		t.Fatal(err)
	}
	if err := a.st.SaveToken("dev", store.NewToken("s.dev", time.Hour, time.Now())); err != nil {
		t.Fatal(err)
	}
	return a, &out
}

func TestExecRunsWithContextEnv(t *testing.T) {
	a, out := execTestApp(t)
	// Variables from the current shell's context must not leak through.
	t.Setenv("VAULT_NAMESPACE", "admin")
	t.Setenv("VAULT_AGENT_ADDR", "http://agent.invalid")
	t.Setenv("VAULTCTX_CONTEXT", "prod")
	t.Setenv("VAULTCTX_ENV_FILE", "/nonexistent/env")
	t.Setenv("EXEC_TEST_KEEP", "kept")

	script := `echo "$VAULTCTX_CONTEXT|$VAULT_TOKEN|${VAULT_NAMESPACE-unset}|${VAULT_AGENT_ADDR-unset}|${VAULTCTX_ENV_FILE-unset}|$EXEC_TEST_KEEP"; printf %s "$VAULT_ADDR" | grep -q '^http://127'`
	if err := a.run(context.Background(), []string{"exec", "dev", "--", "sh", "-c", script}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if got, want := strings.TrimSpace(out.String()), "dev|s.dev|unset|unset|unset|kept"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	st, err := a.st.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if st.Current != "prod" || st.Previous != "" {
		t.Errorf("state changed: %+v", st)
	}
}

func TestExecWithoutDashDash(t *testing.T) {
	a, out := execTestApp(t)
	if err := a.run(context.Background(), []string{"exec", "dev", "sh", "-c", "echo $VAULTCTX_CONTEXT"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); got != "dev" {
		t.Errorf("got %q", got)
	}
}

func TestExecPropagatesExitCode(t *testing.T) {
	a, _ := execTestApp(t)
	err := a.run(context.Background(), []string{"exec", "dev", "--", "sh", "-c", "exit 7"})
	var exitErr *exitCodeError
	if !errors.As(err, &exitErr) || exitErr.code != 7 {
		t.Fatalf("got %v, want exit code 7", err)
	}
}

func TestExecUsage(t *testing.T) {
	a, _ := execTestApp(t)
	for _, args := range [][]string{{"exec"}, {"exec", "dev"}, {"exec", "dev", "--"}, {"exec", "--", "sh"}} {
		if err := a.run(context.Background(), args); !errors.Is(err, errUsage) {
			t.Errorf("%q: got %v, want usage error", args, err)
		}
	}
	if err := a.run(context.Background(), []string{"exec", "nope", "--", "true"}); err == nil {
		t.Error("expected an error for an unknown context")
	}
}

func TestExecEnv(t *testing.T) {
	env := execEnv(
		[]string{"PATH=/bin", "VAULT_TOKEN=old", "VAULT_CAPATH=/x", "VAULTCTX_SHELL=sh", "VAULT_FORMAT=json"},
		map[string]string{"VAULT_ADDR": "https://a", "VAULT_TOKEN": "new", "VAULT_NAMESPACE": ""},
	)
	slices.Sort(env)
	want := []string{"PATH=/bin", "VAULT_ADDR=https://a", "VAULT_FORMAT=json", "VAULT_TOKEN=new"}
	if !slices.Equal(env, want) {
		t.Errorf("got %q, want %q", env, want)
	}
}

func TestExecIsReserved(t *testing.T) {
	if err := store.ValidateName("exec"); err == nil {
		t.Error("'exec' should be reserved")
	}
}
