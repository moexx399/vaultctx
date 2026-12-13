package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/login"
	"github.com/moexx399/vaultctx/internal/store"
)

func newHeadlessTestApp(t *testing.T) *app {
	t.Helper()
	t.Setenv("VAULTCTX_ENV_FILE", "")
	t.Setenv("VAULTCTX_CONTEXT", "")
	return &app{
		st:   &store.Store{Dir: t.TempDir()},
		out:  io.Discard,
		errw: io.Discard,
		now:  time.Now,
	}
}

func TestAddOIDCHeadlessFlags(t *testing.T) {
	a := newHeadlessTestApp(t)
	err := a.run(context.Background(), []string{"add", "remote", "--address", "https://vault.example.com",
		"--method", "oidc", "--skip-browser", "--listen-address", "0.0.0.0", "--callback-host", "devbox.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := a.st.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	c, _ := cfg.Find("remote")
	want := store.Auth{Method: "oidc", SkipBrowser: true, ListenAddress: "0.0.0.0", CallbackHost: "devbox.example.com"}
	if c.Auth.Method != want.Method || c.Auth.SkipBrowser != want.SkipBrowser ||
		c.Auth.ListenAddress != want.ListenAddress || c.Auth.CallbackHost != want.CallbackHost {
		t.Errorf("auth = %+v, want %+v", c.Auth, want)
	}
}

func TestLoginNoBrowser(t *testing.T) {
	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	// A fake Vault whose "user" completes the login out of band as soon as
	// the auth URL has been handed out.
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/oidc/oidc/auth_url", func(w http.ResponseWriter, r *http.Request) {
		go func() {
			resp, err := http.Get(fmt.Sprintf("http://localhost:%d/oidc/callback?state=st&code=cd", port))
			if err == nil {
				resp.Body.Close()
			}
		}()
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"auth_url": "https://idp.example.com/authorize"}})
	})
	mux.HandleFunc("/v1/auth/oidc/oidc/callback", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": "tok", "lease_duration": 3600}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	a := newHeadlessTestApp(t)
	var printed strings.Builder
	a.ui = login.UI{
		Err: &printed,
		OpenBrowser: func(string) error {
			t.Error("OpenBrowser called with --no-browser")
			return nil
		},
	}
	ctx := context.Background()
	if err := a.run(ctx, []string{"add", "dev", "--address", srv.URL, "--method", "oidc",
		"--callback-port", fmt.Sprint(port)}); err != nil {
		t.Fatal(err)
	}
	if err := a.run(ctx, []string{"login", "dev", "--no-browser"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(printed.String(), "https://idp.example.com/authorize") {
		t.Errorf("login URL not printed:\n%s", printed.String())
	}
	tok, err := a.st.LoadToken("dev")
	if err != nil || tok == nil || tok.Token != "tok" {
		t.Fatalf("cached token = %+v, %v", tok, err)
	}
	// --no-browser is not persisted.
	cfg, _ := a.st.LoadConfig()
	if c, _ := cfg.Find("dev"); c.Auth.SkipBrowser {
		t.Error("--no-browser was saved to the config")
	}
}

func TestLoginArgs(t *testing.T) {
	a := newHeadlessTestApp(t)
	for _, args := range [][]string{
		{"login", "a", "b"},
		{"login", "a", "--no-browser", "b"},
	} {
		if err := a.run(context.Background(), args); err != errUsage {
			t.Errorf("%v: err = %v, want usage", args, err)
		}
	}
	if err := a.run(context.Background(), []string{"login", "--no-browser", "missing"}); err == nil ||
		!strings.Contains(err.Error(), `no context named "missing"`) {
		t.Errorf("err = %v", err)
	}
}
