package login

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

// chanWriter sends each write to ch, so a test can react to printed output.
type chanWriter struct {
	ch chan string
}

func (w chanWriter) Write(p []byte) (int, error) {
	w.ch <- string(p)
	return len(p), nil
}

func TestOIDCHeadless(t *testing.T) {
	port := freePort(t)
	mux := http.NewServeMux()
	redirectURIs := make(chan string, 1)
	mux.HandleFunc("/v1/auth/oidc/oidc/auth_url", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		redirectURI := body["redirect_uri"]
		redirectURIs <- redirectURI
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"auth_url": "https://idp.example.com/authorize?" + url.Values{"redirect_uri": {redirectURI}}.Encode(),
		}})
	})
	mux.HandleFunc("/v1/auth/oidc/oidc/callback", func(w http.ResponseWriter, r *http.Request) {
		writeAuth(w, "tok-headless")
	})
	client := newTestClient(t, mux)

	// The user copies the printed URL; their browser (e.g. via an SSH port
	// forward) is then redirected to the listener on listen_address.
	printed := make(chan string)
	go func() {
		visited := false
		for s := range printed {
			if strings.Contains(s, "idp.example.com") && !visited {
				visited = true
				go func() {
					resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/oidc/callback?state=st&code=cd", port))
					if err == nil {
						resp.Body.Close()
					}
				}()
			}
		}
	}()
	ui := UI{
		Err: chanWriter{printed},
		OpenBrowser: func(string) error {
			t.Error("OpenBrowser called with skip_browser set")
			return nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a := store.Auth{
		Method:        "oidc",
		CallbackPort:  port,
		SkipBrowser:   true,
		ListenAddress: "127.0.0.1",
		CallbackHost:  "vault-cb.example",
	}
	secret, err := Login(ctx, client, a, ui)
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := secret.TokenID(); id != "tok-headless" {
		t.Errorf("token = %q", id)
	}
	if got, want := <-redirectURIs, fmt.Sprintf("http://vault-cb.example:%d/oidc/callback", port); got != want {
		t.Errorf("redirect_uri = %q, want %q", got, want)
	}
}

func TestOIDCRedirectURIDefaults(t *testing.T) {
	port := freePort(t)
	mux := http.NewServeMux()
	redirectURIs := make(chan string, 1)
	mux.HandleFunc("/v1/auth/oidc/oidc/auth_url", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		redirectURIs <- body["redirect_uri"]
		w.WriteHeader(http.StatusBadRequest) // stop here
	})
	client := newTestClient(t, mux)
	_, _ = Login(context.Background(), client, store.Auth{Method: "oidc", CallbackPort: port}, UI{Err: io.Discard})
	if got, want := <-redirectURIs, fmt.Sprintf("http://localhost:%d/oidc/callback", port); got != want {
		t.Errorf("redirect_uri = %q, want %q", got, want)
	}
}
