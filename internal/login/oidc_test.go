package login

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

// fakeOIDCVault serves auth_url (redirecting straight back to the local
// callback with state and code) and callback endpoints.
func fakeOIDCVault(t *testing.T, port int) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/oidc/oidc/auth_url", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"auth_url": fmt.Sprintf("http://localhost:%d/oidc/callback?state=st&code=cd", port),
		}})
	})
	mux.HandleFunc("/v1/auth/oidc/oidc/callback", func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); q.Get("state") != "st" || q.Get("code") != "cd" {
			t.Errorf("callback query = %v", q)
		}
		writeAuth(w, "tok-oidc")
	})
	return mux
}

func TestOIDCStrayCallbackDoesNotEndLogin(t *testing.T) {
	port := freePort(t)
	client := newTestClient(t, fakeOIDCVault(t, port))

	strayStatus := make(chan int, 1)
	ui := UI{Err: io.Discard, OpenBrowser: func(u string) error {
		go func() {
			// A prefetch or stray local request without state comes first.
			resp, err := http.Get(fmt.Sprintf("http://localhost:%d/oidc/callback", port))
			if err != nil {
				t.Errorf("stray request: %v", err)
				strayStatus <- 0
				return
			}
			resp.Body.Close()
			strayStatus <- resp.StatusCode
			// Then the real redirect from the provider.
			if resp, err := http.Get(u); err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	secret, err := Login(ctx, client, store.Auth{Method: "oidc", CallbackPort: port}, ui)
	if err != nil {
		t.Fatalf("stray request ended the login: %v", err)
	}
	if id, _ := secret.TokenID(); id != "tok-oidc" {
		t.Errorf("token = %q", id)
	}
	if got := <-strayStatus; got != http.StatusBadRequest {
		t.Errorf("stray request status = %d, want 400", got)
	}
}

func TestOIDCTimeout(t *testing.T) {
	old := oidcTimeout
	oidcTimeout = 100 * time.Millisecond
	t.Cleanup(func() { oidcTimeout = old })

	port := freePort(t)
	client := newTestClient(t, fakeOIDCVault(t, port))
	// The browser never comes back.
	ui := UI{Err: io.Discard, OpenBrowser: func(string) error { return nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := Login(ctx, client, store.Auth{Method: "oidc", CallbackPort: port}, ui)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v, want timeout", err)
	}
	if ctx.Err() != nil {
		t.Fatal("login waited for the outer context instead of its own timeout")
	}
}
