package login

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/vault/api"

	"github.com/moexx399/vaultctx/internal/store"
)

// Values with characters that URLs, JSON and HTML encode differently.
const (
	testCode     = "code/MARK+1&<x>"
	testState    = "state_MARK.2"
	testIDToken  = "eyJ.idtoken-MARK.3"
	testPassword = `pass"MARK 4%`
	testToken    = "hvs.token-MARK-5"
	testJWT      = "eyJ.jwt-MARK.6"
)

// failure is a way in which a request to Vault fails.
type failure struct {
	name string
	// handle answers the failing request.
	handle func(t *testing.T, w http.ResponseWriter, r *http.Request)
	want   []string
}

func replyErrors(status int, msgs ...string) func(*testing.T, http.ResponseWriter, *http.Request) {
	return func(_ *testing.T, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]any{"errors": msgs})
	}
}

func redirectTo(w http.ResponseWriter, r *http.Request, base string) {
	w.Header().Set("Location", base+r.URL.RequestURI())
	w.WriteHeader(http.StatusTemporaryRedirect)
}

// echo returns the request as a server might quote it in an error.
func echo(r *http.Request) string {
	body, _ := io.ReadAll(r.Body)
	return fmt.Sprintf("url %s query %v token %s body %s", r.URL, r.URL.Query(), r.Header.Get("X-Vault-Token"), body)
}

var failures = []failure{
	{"400", replyErrors(400, `role "eng" not found`), []string{"400 Bad Request", `role "eng" not found`}},
	{"403", replyErrors(403, "permission denied"), []string{"403 Forbidden", "permission denied"}},
	{"500", replyErrors(500, "1 error occurred", "storage is sealed"), []string{"500 Internal Server Error", "1 error occurred; storage is sealed"}},
	{"no reason", replyErrors(400), []string{"400 Bad Request"}},
	{"quoted request", func(_ *testing.T, w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]any{"errors": []string{"bad request: " + echo(r)}})
	}, []string{"400 Bad Request", "bad request"}},
	{"quoted request in HTML", func(_ *testing.T, w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(502)
		fmt.Fprintf(w, "<html>proxy failed: %s</html>", html.EscapeString(echo(r)))
	}, []string{"502 Bad Gateway", "proxy failed"}},
	{"not JSON", func(_ *testing.T, w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "<html>")
	}, []string{"not valid JSON"}},
	{"warning", func(_ *testing.T, w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{}, "warnings": []string{"ignored: " + echo(r)}})
	}, []string{"no token", "warning from Vault: ignored"}},
	{"dropped", func(t *testing.T, w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}, []string{"connection was closed"}},
	{"refused", func(_ *testing.T, w http.ResponseWriter, r *http.Request) {
		// Nothing listens on port 1.
		redirectTo(w, r, "http://127.0.0.1:1")
	}, []string{"127.0.0.1:1", "refused"}},
	{"timeout", func(_ *testing.T, _ http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body) // lets the server notice that the client left
		<-r.Context().Done()
	}, []string{"timed out"}},
	{"TLS", func(t *testing.T, w http.ResponseWriter, r *http.Request) {
		other := httptest.NewUnstartedServer(http.NotFoundHandler())
		other.Config.ErrorLog = log.New(io.Discard, "", 0)
		other.StartTLS()
		t.Cleanup(other.Close)
		redirectTo(w, r, other.URL)
	}, []string{"certificate"}},
	{"redirect", func(t *testing.T, w http.ResponseWriter, r *http.Request) {
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			replyErrors(403, "permission denied")(t, w, r)
		}))
		t.Cleanup(other.Close)
		redirectTo(w, r, other.URL)
	}, []string{"403 Forbidden", "permission denied"}},
	{"redirect loop", func(_ *testing.T, w http.ResponseWriter, r *http.Request) {
		redirectTo(w, r, "http://"+r.Host)
	}, []string{"empty login response"}},
	{"bad redirect", func(_ *testing.T, w http.ResponseWriter, r *http.Request) {
		redirectTo(w, r, "http://bad host")
	}, []string{"invalid redirect"}},
}

// hiddenForms returns v as it may appear in a message.
func hiddenForms(v string) []string {
	quoted, _ := json.Marshal(v)
	return []string{
		v, url.QueryEscape(v), url.PathEscape(v), html.EscapeString(v),
		string(quoted[1 : len(quoted)-1]), html.EscapeString(url.QueryEscape(v)),
	}
}

func checkHidden(t *testing.T, where, text string, values ...string) {
	t.Helper()
	for _, v := range append(values, testCode, testState, testIDToken, testPassword, testToken, testJWT) {
		if v == "" {
			t.Error("empty value to look for")
			continue
		}
		for _, form := range hiddenForms(v) {
			if strings.Contains(text, form) {
				t.Errorf("%s contains %q:\n%s", where, form, text)
				break
			}
		}
	}
	if strings.Contains(text, "MARK") {
		t.Errorf("%s contains part of a value:\n%s", where, text)
	}
}

func checkReason(t *testing.T, where, text string, want []string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("%s does not say %q:\n%s", where, w, text)
		}
	}
}

func shortTimeout(client *api.Client, f failure) {
	if f.name == "timeout" {
		client.SetClientTimeout(300 * time.Millisecond)
	}
}

func TestLoginErrorsAreShort(t *testing.T) {
	for _, m := range []struct {
		name string
		auth store.Auth
	}{
		{"userpass", store.Auth{Method: "userpass", Username: "alice"}},
		{"ldap with passcode", store.Auth{Method: "ldap", Username: "alice", Params: map[string]string{"password": testPassword, "passcode": testCode}}},
		{"token", store.Auth{Method: "token"}},
		{"token param", store.Auth{Method: "token", Params: map[string]string{"token": testToken}}},
		{"jwt", store.Auth{Method: "jwt", Role: "eng", Params: map[string]string{"jwt": testJWT}}},
		{"azure", store.Auth{Method: "azure", Role: "eng", Params: map[string]string{"jwt": testJWT}}},
		{"oidc auth_url", store.Auth{Method: "oidc", Role: "eng"}},
	} {
		for _, f := range failures {
			t.Run(m.name+"/"+f.name, func(t *testing.T) {
				var (
					mu    sync.Mutex
					nonce = "unused-nonce"
				)
				client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					raw, _ := io.ReadAll(r.Body)
					r.Body = io.NopCloser(bytes.NewReader(raw))
					var body map[string]string
					if json.Unmarshal(raw, &body); body["client_nonce"] != "" {
						mu.Lock()
						nonce = body["client_nonce"]
						mu.Unlock()
					}
					f.handle(t, w, r)
				}))
				shortTimeout(client, f)
				a := m.auth
				if a.Method == "oidc" {
					a.CallbackPort = freePort(t)
				}
				var printed strings.Builder
				ui := UI{Err: &printed, ReadSecret: func(prompt string) (string, error) {
					if strings.HasPrefix(prompt, "Token") {
						return testToken, nil
					}
					return testPassword, nil
				}}
				_, err := Login(t.Context(), client, a, ui)
				if err == nil {
					t.Fatal("login succeeded")
				}
				want := f.want
				switch {
				case a.Method != "oidc":
				case f.name == "warning":
					want = []string{"no OIDC auth URL", "warning from Vault: ignored"}
				case f.name == "redirect loop":
					want = []string{"no OIDC auth URL"}
				}
				mu.Lock()
				defer mu.Unlock()
				checkReason(t, "error", err.Error(), want)
				checkHidden(t, "error", err.Error(), nonce)
				checkHidden(t, "output", printed.String(), nonce)
			})
		}
	}
}

func TestOIDCCallbackErrorsAreShort(t *testing.T) {
	for _, f := range failures {
		t.Run(f.name, func(t *testing.T) {
			port := freePort(t)
			var (
				mu    sync.Mutex
				nonce string
			)
			client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/oidc/callback") {
					f.handle(t, w, r)
					return
				}
				var body map[string]string
				json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				nonce = body["client_nonce"]
				mu.Unlock()
				json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
					"auth_url": "https://idp.example.com/authorize",
				}})
			}))

			pages := make(chan string, 1)
			var printed strings.Builder
			ui := UI{Err: &printed, OpenBrowser: func(string) error {
				shortTimeout(client, f)
				go func() {
					// The provider sends the browser back with a form.
					resp, err := http.PostForm(fmt.Sprintf("http://127.0.0.1:%d/oidc/callback", port), url.Values{
						"code": {testCode}, "state": {testState}, "id_token": {testIDToken},
					})
					if err != nil {
						pages <- "no page: " + err.Error()
						return
					}
					defer resp.Body.Close()
					body, _ := io.ReadAll(resp.Body)
					pages <- string(body)
				}()
				return nil
			}}
			_, err := Login(t.Context(), client, store.Auth{Method: "oidc", Role: "eng", CallbackPort: port}, ui)
			if err == nil {
				t.Fatal("login succeeded")
			}
			page := <-pages
			mu.Lock()
			defer mu.Unlock()
			checkReason(t, "page", html.UnescapeString(page), append([]string{"Vault login failed"}, f.want...))
			checkReason(t, "error", err.Error(), f.want)
			for where, text := range map[string]string{
				"page": page, "unescaped page": html.UnescapeString(page), "error": err.Error(), "output": printed.String(),
			} {
				checkHidden(t, where, text, nonce)
			}
		})
	}
}

func TestOIDCProviderErrorIsShort(t *testing.T) {
	port := freePort(t)
	q := url.Values{
		"error": {"access_denied"}, "state": {testState}, "code": {testCode},
		"error_description": {"not allowed <b>\x1b[2J code " + testCode + " state " + testState},
	}
	client := newTestClient(t, callbackVault(port, q.Encode(), http.NotFound))
	pages := make(chan string, 1)
	ui := UI{Err: io.Discard, OpenBrowser: func(u string) error {
		go func() {
			resp, err := http.Get(u)
			if err != nil {
				pages <- err.Error()
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			pages <- string(body)
		}()
		return nil
	}}
	_, err := Login(t.Context(), client, store.Auth{Method: "oidc", CallbackPort: port}, ui)
	if err == nil {
		t.Fatal("login succeeded")
	}
	page := <-pages
	checkReason(t, "error", err.Error(), []string{"access_denied not allowed <b>"})
	checkReason(t, "page", page, []string{"access_denied not allowed &lt;b&gt;"})
	checkHidden(t, "error", err.Error())
	checkHidden(t, "page", page)
	if strings.Contains(err.Error()+page, "\x1b") {
		t.Errorf("control character in %q or %q", err, page)
	}
}

func TestOIDCRefusedLoginURLIsShort(t *testing.T) {
	for _, query := range []string{
		"?state=" + testState, "?a=b c&state=" + testState, "?a='&state=" + testState, "#x\n&state=" + testState,
	} {
		client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"auth_url": "http://idp.example.com/auth" + query}})
		}))
		_, err := Login(t.Context(), client, store.Auth{Method: "oidc", CallbackPort: freePort(t)}, UI{Err: io.Discard})
		if err == nil {
			t.Fatal("login URL accepted")
		}
		checkReason(t, "error", err.Error(), []string{"refusing the login URL", "http://idp.example.com/auth"})
		checkHidden(t, "error", err.Error())
	}
}

func TestSafeError(t *testing.T) {
	inner := &api.ResponseError{HTTPMethod: "GET", URL: "https://v/x?code=" + testState, StatusCode: 403, Errors: []string{"permission denied"}}
	const short = "Vault returned 403 Forbidden: permission denied"
	dial := &url.Error{Op: "Get", URL: "https://v/x?code=" + testState, Err: errors.New("connection refused")}
	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{"response", inner, short},
		{"wrapped", fmt.Errorf("a: %w", fmt.Errorf("b: %w", inner)), "a: b: " + short},
		{"wrapped twice", fmt.Errorf("a: %w; b: %w", inner, dial), "a: " + short + "; b: connection refused"},
		{"joined", errors.Join(inner, dial), short + "\nconnection refused"},
		{"nested URL error", &url.Error{Op: "Get", URL: "https://v/?state=" + testState, Err: dial}, "connection refused"},
		{"flattened", fmt.Errorf("a: %v", dial), `a: Get "https://v/x?...": connection refused`},
		{"timeout", &url.Error{Op: "Get", URL: dial.URL, Err: context.DeadlineExceeded}, "request timed out"},
		{"queries", errors.New(`why? see /a?b=c#d, "/e#f=g" and /h?i#j=k`), `why? see /a?... "/e?..." and /h?...`},
		{"userinfo", errors.New("bad https://user:" + testState + "@v/x"), "bad https://v/x"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := SafeError(tt.err).Error(); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
	if SafeError(nil) != nil {
		t.Error("SafeError(nil) is not nil")
	}
	start := time.Now()
	if got := SafeError(errors.New(hugeError)).Error(); got != hugeError {
		t.Error("long message changed")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("long message took %s", d)
	}
	if got := SafeError(errors.New("a cd b"), "cd", "").Error(); got != "a cd b" {
		t.Errorf("short value hidden: %q", got)
	}
}
