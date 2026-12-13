package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/login"
	"github.com/moexx399/vaultctx/internal/store"
)

// fakeVault is a minimal in-memory Vault HTTP API for tests: token
// lookup-self, revoke-self and userpass login.
type fakeVault struct {
	*httptest.Server

	mu sync.Mutex
	// tokens maps valid token IDs to their details.
	tokens map[string]fakeToken
	// users maps userpass usernames to passwords.
	users map[string]string
	// status, when non-zero, is returned for every request.
	status int
	// calls counts requests by "METHOD path".
	calls map[string]int
	seq   int
}

type fakeToken struct {
	TTL         time.Duration
	Policies    []string
	DisplayName string
}

func newFakeVault(t *testing.T) *fakeVault {
	t.Helper()
	fv := &fakeVault{
		tokens: map[string]fakeToken{},
		users:  map[string]string{},
		calls:  map[string]int{},
	}
	fv.Server = httptest.NewServer(http.HandlerFunc(fv.serve))
	t.Cleanup(fv.Close)
	return fv
}

// addToken registers a valid token.
func (fv *fakeVault) addToken(id string, ttl time.Duration, displayName string, policies ...string) {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	fv.tokens[id] = fakeToken{TTL: ttl, Policies: policies, DisplayName: displayName}
}

func (fv *fakeVault) hasToken(id string) bool {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	_, ok := fv.tokens[id]
	return ok
}

// setStatus forces every response to the given status (0 restores normal
// behaviour).
func (fv *fakeVault) setStatus(code int) {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	fv.status = code
}

func (fv *fakeVault) count(key string) int {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	return fv.calls[key]
}

func (fv *fakeVault) serve(w http.ResponseWriter, r *http.Request) {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	fv.calls[r.Method+" "+r.URL.Path]++
	if fv.status != 0 {
		fakeVaultError(w, fv.status, "forced error")
		return
	}
	tok := r.Header.Get("X-Vault-Token")
	switch {
	case r.URL.Path == "/v1/auth/token/lookup-self" && r.Method == http.MethodGet:
		info, ok := fv.tokens[tok]
		if !ok {
			fakeVaultError(w, http.StatusForbidden, "permission denied")
			return
		}
		writeJSON(w, map[string]any{"data": map[string]any{
			"id":           tok,
			"ttl":          int(info.TTL / time.Second),
			"policies":     info.Policies,
			"display_name": info.DisplayName,
		}})
	case r.URL.Path == "/v1/auth/token/revoke-self" && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		if _, ok := fv.tokens[tok]; !ok {
			fakeVaultError(w, http.StatusForbidden, "permission denied")
			return
		}
		delete(fv.tokens, tok)
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.URL.Path, "/v1/auth/userpass/login/") && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		user := strings.TrimPrefix(r.URL.Path, "/v1/auth/userpass/login/")
		var body struct {
			Password string `json:"password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if pw, ok := fv.users[user]; !ok || pw != body.Password {
			fakeVaultError(w, http.StatusBadRequest, "invalid username or password")
			return
		}
		fv.seq++
		id := "hvs.userpass-" + user + "-" + strconv.Itoa(fv.seq)
		fv.tokens[id] = fakeToken{TTL: time.Hour, Policies: []string{"default"}, DisplayName: "userpass-" + user}
		writeJSON(w, map[string]any{"auth": map[string]any{
			"client_token":   id,
			"lease_duration": 3600,
			"renewable":      true,
			"policies":       []string{"default"},
		}})
	default:
		fakeVaultError(w, http.StatusNotFound, "no handler for "+r.Method+" "+r.URL.Path)
	}
}

func fakeVaultError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{msg}})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// unreachableAddr returns the address of a server that has been shut down,
// so connections to it are refused.
func unreachableAddr(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close()
	return addr
}

// testApp is an app wired to a temporary store with captured output.
type testApp struct {
	*app
	out, errw *bytes.Buffer
}

// newTestApp returns an app backed by a fresh temporary store. It clears the
// environment variables vaultctx reads and disables client retries so
// unreachable-server tests stay fast.
func newTestApp(t *testing.T, contexts ...store.Context) *testApp {
	t.Helper()
	t.Setenv("VAULTCTX_CONTEXT", "")
	t.Setenv("VAULTCTX_ENV_FILE", "")
	t.Setenv("VAULTCTX_SHELL", "")
	t.Setenv("VAULT_MAX_RETRIES", "0")
	t.Setenv("VAULT_CLIENT_TIMEOUT", "5s")
	st := &store.Store{Dir: t.TempDir()}
	if len(contexts) > 0 {
		if err := st.SaveConfig(&store.Config{Contexts: contexts}); err != nil {
			t.Fatal(err)
		}
	}
	out, errw := &bytes.Buffer{}, &bytes.Buffer{}
	return &testApp{
		app: &app{
			st:   st,
			out:  out,
			errw: errw,
			now:  time.Now,
			ui: login.UI{
				Err: errw,
				ReadSecret: func(prompt string) (string, error) {
					t.Errorf("unexpected prompt %q", prompt)
					return "", io.EOF
				},
				OpenBrowser: func(string) error { return nil },
			},
		},
		out:  out,
		errw: errw,
	}
}

func tokenContext(name, addr string, params map[string]string) store.Context {
	return store.Context{Name: name, Address: addr, Auth: store.Auth{Method: "token", Params: params}}
}

func (ta *testApp) saveToken(t *testing.T, name, id string, ttl time.Duration) {
	t.Helper()
	if err := ta.st.SaveToken(name, store.NewToken(id, ttl, time.Now())); err != nil {
		t.Fatal(err)
	}
}

func (ta *testApp) cachedToken(t *testing.T, name string) string {
	t.Helper()
	tok, err := ta.st.LoadToken(name)
	if err != nil {
		t.Fatal(err)
	}
	if tok == nil {
		return ""
	}
	return tok.Token
}

func (ta *testApp) state(t *testing.T) store.State {
	t.Helper()
	st, err := ta.st.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	return *st
}

func (ta *testApp) setState(t *testing.T, current, previous string) {
	t.Helper()
	if err := ta.st.SaveState(&store.State{Current: current, Previous: previous}); err != nil {
		t.Fatal(err)
	}
}
