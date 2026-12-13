package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

// renewVault is a minimal Vault server for token renewal tests.
type renewVault struct {
	mu sync.Mutex
	// renewStatus is the HTTP status for renew-self (0 means 200).
	renewStatus int
	// renewTTL is the lease duration returned by renew-self, in seconds.
	renewTTL int
	calls    []string
}

func (f *renewVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, r.URL.Path)
	f.mu.Unlock()
	switch r.URL.Path {
	case "/v1/auth/token/renew-self":
		if f.renewStatus != 0 {
			w.WriteHeader(f.renewStatus)
			json.NewEncoder(w).Encode(map[string]any{"errors": []string{"renewal refused"}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{"client_token": r.Header.Get("X-Vault-Token"), "lease_duration": f.renewTTL, "renewable": true},
		})
	case "/v1/auth/token/lookup-self":
		json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"id": r.Header.Get("X-Vault-Token"), "ttl": 3600, "renewable": true},
		})
	case "/v1/auth/approle/login":
		json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{"client_token": "hvs.fresh", "lease_duration": 7200, "renewable": true},
		})
	default:
		http.NotFound(w, r)
	}
}

func (f *renewVault) called(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == path {
			return true
		}
	}
	return false
}

func (f *renewVault) snapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func newRenewTestApp(t *testing.T, fv *renewVault) (*app, *store.Context, *bytes.Buffer, time.Time) {
	t.Helper()
	srv := httptest.NewServer(fv)
	t.Cleanup(srv.Close)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	errw := &bytes.Buffer{}
	a := &app{
		st:   &store.Store{Dir: t.TempDir()},
		out:  &bytes.Buffer{},
		errw: errw,
		now:  func() time.Time { return now },
	}
	c := &store.Context{
		Name:    "dev",
		Address: srv.URL,
		Auth:    store.Auth{Method: "approle", Params: map[string]string{"role_id": "r"}},
	}
	return a, c, errw, now
}

// nearExpiry returns a 1h token issued 59m30s ago: still valid for 30s, but
// inside the 1 minute expiry margin.
func nearExpiry(now time.Time, renewable bool) *store.Token {
	tok := store.NewToken("hvs.cached", time.Hour, now.Add(-59*time.Minute-30*time.Second))
	tok.Renewable = renewable
	return tok
}

func TestEnsureTokenRenewsNearExpiry(t *testing.T) {
	fv := &renewVault{renewTTL: 3600}
	a, c, errw, now := newRenewTestApp(t, fv)
	if err := a.st.SaveToken(c.Name, nearExpiry(now, true)); err != nil {
		t.Fatal(err)
	}
	tok, err := a.ensureToken(context.Background(), c, false)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Token != "hvs.cached" {
		t.Errorf("token = %q, want the renewed cached token", tok.Token)
	}
	if fv.called("/v1/auth/approle/login") {
		t.Error("logged in again instead of renewing")
	}
	cached, err := a.st.LoadToken(c.Name)
	if err != nil {
		t.Fatal(err)
	}
	if want := now.Add(time.Hour); !cached.ExpiresAt.Equal(want) || !cached.Renewable {
		t.Errorf("cached token = %+v, want expiry %v and renewable", cached, want)
	}
	if !strings.Contains(errw.String(), "Renewed token") {
		t.Errorf("stderr = %q", errw.String())
	}
}

func TestEnsureTokenLogsInWhenRenewalFails(t *testing.T) {
	fv := &renewVault{renewStatus: http.StatusForbidden}
	a, c, _, now := newRenewTestApp(t, fv)
	if err := a.st.SaveToken(c.Name, nearExpiry(now, true)); err != nil {
		t.Fatal(err)
	}
	tok, err := a.ensureToken(context.Background(), c, false)
	if err != nil {
		t.Fatal(err)
	}
	if !fv.called("/v1/auth/token/renew-self") || tok.Token != "hvs.fresh" {
		t.Errorf("token = %q, calls = %v; want renewal attempt then login", tok.Token, fv.snapshot())
	}
}

func TestEnsureTokenLogsInWhenRenewalDoesNotExtend(t *testing.T) {
	// Max TTL reached: Vault renews but only for the remaining 30s.
	fv := &renewVault{renewTTL: 30}
	a, c, errw, now := newRenewTestApp(t, fv)
	if err := a.st.SaveToken(c.Name, nearExpiry(now, true)); err != nil {
		t.Fatal(err)
	}
	tok, err := a.ensureToken(context.Background(), c, false)
	if err != nil {
		t.Fatal(err)
	}
	if !fv.called("/v1/auth/token/renew-self") || tok.Token != "hvs.fresh" {
		t.Errorf("token = %q, calls = %v; want renewal attempt then login", tok.Token, fv.snapshot())
	}
	if !strings.Contains(errw.String(), "maximum TTL") {
		t.Errorf("stderr = %q", errw.String())
	}
}

func TestEnsureTokenSkipsRenewalWhenNotRenewable(t *testing.T) {
	fv := &renewVault{renewTTL: 3600}
	a, c, _, now := newRenewTestApp(t, fv)
	// Legacy token files have no renewable field and behave like this.
	if err := a.st.SaveToken(c.Name, nearExpiry(now, false)); err != nil {
		t.Fatal(err)
	}
	tok, err := a.ensureToken(context.Background(), c, false)
	if err != nil {
		t.Fatal(err)
	}
	if fv.called("/v1/auth/token/renew-self") || tok.Token != "hvs.fresh" {
		t.Errorf("token = %q, calls = %v; want login without renewal", tok.Token, fv.snapshot())
	}
}

func TestEnsureTokenSkipsRenewalWhenActuallyExpired(t *testing.T) {
	fv := &renewVault{renewTTL: 3600}
	a, c, _, now := newRenewTestApp(t, fv)
	expired := store.NewToken("hvs.cached", time.Hour, now.Add(-2*time.Hour))
	expired.Renewable = true
	if err := a.st.SaveToken(c.Name, expired); err != nil {
		t.Fatal(err)
	}
	tok, err := a.ensureToken(context.Background(), c, false)
	if err != nil {
		t.Fatal(err)
	}
	if fv.called("/v1/auth/token/renew-self") || tok.Token != "hvs.fresh" {
		t.Errorf("token = %q, calls = %v; want login without renewal", tok.Token, fv.snapshot())
	}
}

func TestLoginCachesRenewable(t *testing.T) {
	fv := &renewVault{}
	a, c, _, now := newRenewTestApp(t, fv)
	if _, err := a.ensureToken(context.Background(), c, true); err != nil {
		t.Fatal(err)
	}
	cached, err := a.st.LoadToken(c.Name)
	if err != nil {
		t.Fatal(err)
	}
	if cached.Token != "hvs.fresh" || !cached.Renewable || !cached.ExpiresAt.Equal(now.Add(2*time.Hour)) {
		t.Errorf("cached token = %+v", cached)
	}
}
