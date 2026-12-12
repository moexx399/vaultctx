package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

// statusVault serves auth/token/lookup-self: "hvs.good" is valid with the
// given ttl, any other token gets a 403.
func statusVault(t *testing.T, ttl int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/auth/token/lookup-self" || r.Header.Get("X-Vault-Token") != "hvs.good" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"id":           "hvs.good",
			"ttl":          ttl,
			"policies":     []string{"default", "dev"},
			"display_name": "oidc-alice",
		}})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

var statusNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// newStatusApp returns an app with one context "dev" at addr and, unless
// token is empty, a cached token for it expiring in an hour.
func newStatusApp(t *testing.T, addr, token string) (*app, *bytes.Buffer) {
	t.Helper()
	t.Setenv("VAULTCTX_CONTEXT", "")
	t.Setenv("VAULT_MAX_RETRIES", "0")
	st := &store.Store{Dir: t.TempDir()}
	cfg := &store.Config{Contexts: []store.Context{{
		Name: "dev", Address: addr, Namespace: "team-a",
		Auth: store.Auth{Method: "oidc", Mount: "sso", Role: "engineer"},
	}}}
	if err := st.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveState(&store.State{Current: "dev"}); err != nil {
		t.Fatal(err)
	}
	if token != "" {
		if err := st.SaveToken("dev", store.NewToken(token, time.Hour, statusNow)); err != nil {
			t.Fatal(err)
		}
	}
	out := &bytes.Buffer{}
	return &app{st: st, out: out, errw: &bytes.Buffer{}, now: func() time.Time { return statusNow }}, out
}

func runStatusJSON(t *testing.T, a *app, out *bytes.Buffer, args ...string) map[string]any {
	t.Helper()
	out.Reset()
	if err := a.run(context.Background(), append([]string{"status"}, args...)); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON %q: %v", out, err)
	}
	return got
}

func TestStatusJSONValidToken(t *testing.T) {
	a, out := newStatusApp(t, statusVault(t, 1800), "hvs.good")
	got := runStatusJSON(t, a, out, "--json")
	want := map[string]any{
		"context":   "dev",
		"address":   got["address"],
		"namespace": "team-a",
		"auth":      map[string]any{"method": "oidc", "mount": "sso", "role": "engineer"},
		"token": map[string]any{
			"state":        "valid",
			"expires_at":   "2026-01-02T03:34:05Z",
			"ttl_seconds":  1800.0,
			"display_name": "oidc-alice",
			"policies":     []any{"default", "dev"},
			"error":        nil,
		},
	}
	if !strings.HasPrefix(got["address"].(string), "http://127.0.0.1:") {
		t.Errorf("address = %v", got["address"])
	}
	assertJSONEqual(t, got, want)
}

func TestStatusJSONNeverExpiringToken(t *testing.T) {
	a, out := newStatusApp(t, statusVault(t, 0), "hvs.good")
	tok := runStatusJSON(t, a, out, "dev", "--json")["token"].(map[string]any)
	if tok["state"] != "valid" || tok["expires_at"] != nil || tok["ttl_seconds"] != 0.0 {
		t.Errorf("token = %v", tok)
	}
}

func TestStatusJSONNoToken(t *testing.T) {
	a, out := newStatusApp(t, "http://127.0.0.1:1", "")
	tok := runStatusJSON(t, a, out, "--json", "dev")["token"].(map[string]any)
	assertJSONEqual(t, tok, map[string]any{
		"state": "none", "expires_at": nil, "ttl_seconds": nil,
		"display_name": "", "policies": []any{}, "error": nil,
	})
}

func TestStatusJSONExpiredTokenIsNone(t *testing.T) {
	a, out := newStatusApp(t, "http://127.0.0.1:1", "hvs.good")
	a.now = func() time.Time { return statusNow.Add(2 * time.Hour) }
	tok := runStatusJSON(t, a, out, "--json")["token"].(map[string]any)
	if tok["state"] != "none" {
		t.Errorf("token = %v", tok)
	}
}

func TestStatusJSONUnverified(t *testing.T) {
	for name, addr := range map[string]func(*testing.T) string{
		"rejected": func(t *testing.T) string { return statusVault(t, 60) },
		"unreachable": func(t *testing.T) string {
			srv := httptest.NewServer(http.NotFoundHandler())
			srv.Close()
			return srv.URL
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, out := newStatusApp(t, addr(t), "hvs.bad")
			tok := runStatusJSON(t, a, out, "--json")["token"].(map[string]any)
			if tok["state"] != "unverified" {
				t.Errorf("state = %v", tok["state"])
			}
			if e, _ := tok["error"].(string); e == "" {
				t.Errorf("error = %v, want a message", tok["error"])
			}
			// Expiry comes from the cache when Vault can't be asked.
			if tok["expires_at"] != "2026-01-02T04:04:05Z" || tok["ttl_seconds"] != 3600.0 {
				t.Errorf("expiry = %v / %v", tok["expires_at"], tok["ttl_seconds"])
			}
		})
	}
}

func TestStatusHumanOutputUnchanged(t *testing.T) {
	addr := statusVault(t, 1800)
	a, out := newStatusApp(t, addr, "hvs.good")
	if err := a.run(context.Background(), []string{"status"}); err != nil {
		t.Fatal(err)
	}
	want := "Context:    dev\n" +
		"Address:    " + addr + "\n" +
		"Namespace:  team-a\n" +
		"Auth:       oidc (mount sso, role engineer)\n" +
		"Token:      valid, token expires in 30m0s\n" +
		"Identity:   oidc-alice\n" +
		"Policies:   default, dev\n"
	if out.String() != want {
		t.Errorf("status:\n%s\nwant:\n%s", out, want)
	}

	a, out = newStatusApp(t, addr, "")
	if err := a.run(context.Background(), []string{"status", "dev"}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(out.String(), "Token:      none (run 'vaultctx login')\n") {
		t.Errorf("status without token:\n%s", out)
	}

	a, out = newStatusApp(t, addr, "hvs.bad")
	if err := a.run(context.Background(), []string{"status"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Token:      cached, but lookup failed: ") {
		t.Errorf("status with rejected token:\n%s", out)
	}
}

func TestStatusArgs(t *testing.T) {
	a, _ := newStatusApp(t, "http://127.0.0.1:1", "")
	for _, args := range [][]string{{"dev", "dev"}, {"dev", "--json", "dev"}, {"--json", "a", "b"}} {
		if err := a.run(context.Background(), append([]string{"status"}, args...)); err != errUsage {
			t.Errorf("status %v: err = %v, want usage", args, err)
		}
	}
	if err := a.run(context.Background(), []string{"status", "--bogus"}); err == nil {
		t.Error("status --bogus: expected error")
	}
	if err := a.run(context.Background(), []string{"status", "missing", "--json"}); err == nil {
		t.Error("status missing: expected error")
	}
}

func assertJSONEqual(t *testing.T, got, want any) {
	t.Helper()
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if !bytes.Equal(g, w) {
		t.Errorf("got  %s\nwant %s", g, w)
	}
}
