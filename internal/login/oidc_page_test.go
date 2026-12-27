package login

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

// slowListener delays every write to the browser, so a server that stops
// before its reply is sent always cuts the reply off.
type slowListener struct{ net.Listener }

func (l slowListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return slowConn{c}, nil
}

type slowConn struct{ net.Conn }

func (c slowConn) Write(p []byte) (int, error) {
	time.Sleep(100 * time.Millisecond)
	return c.Conn.Write(p)
}

// slowReplies applies to the port from freePort, so call that first.
func slowReplies(t *testing.T) {
	t.Helper()
	old := listen
	listen = func(network, addr string) (net.Listener, error) {
		ln, err := old(network, addr)
		if err != nil {
			return nil, err
		}
		return slowListener{ln}, nil
	}
	t.Cleanup(func() { listen = old })
}

// callbackVault redirects straight back to the local callback with query and
// answers the token exchange with exchange.
func callbackVault(port int, query string, exchange http.HandlerFunc) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/oidc/oidc/auth_url", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"auth_url": fmt.Sprintf("http://localhost:%d/oidc/callback?%s", port, query),
		}})
	})
	mux.HandleFunc("/v1/auth/oidc/oidc/callback", exchange)
	return mux
}

func vaultError(msg string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{"errors": []string{msg}})
	}
}

// checkPortFree checks that the login closed the listener from freePort. It
// does not listen on the port again: another program may have it by now.
func checkPortFree(t *testing.T) {
	t.Helper()
	if err := callbackListener.SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
		t.Errorf("callback listener still open (%v)", err)
	}
}

func TestOIDCBrowserGetsWholePage(t *testing.T) {
	ok := func(w http.ResponseWriter, r *http.Request) { writeAuth(w, "tok-oidc") }
	for _, tt := range []struct {
		name, query string
		exchange    http.HandlerFunc
		status      int
		page        string
		wantErr     string
	}{
		{"success", "state=st&code=cd", ok, http.StatusOK, "Vault login succeeded", ""},
		{"provider error", "error=access_denied&error_description=not+allowed", ok, http.StatusBadRequest, "access_denied not allowed", "access_denied"},
		{"vault error", "state=st&code=cd", vaultError("role not found"), http.StatusBadRequest, "role not found", "role not found"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			port := freePort(t)
			slowReplies(t)
			client := newTestClient(t, callbackVault(port, tt.query, tt.exchange))

			type reply struct {
				status int
				body   string
				err    error
			}
			replies := make(chan reply, 1)
			ui := UI{Err: io.Discard, OpenBrowser: func(u string) error {
				go func() {
					resp, err := http.Get(u)
					if err != nil {
						replies <- reply{err: err}
						return
					}
					defer resp.Body.Close()
					body, err := io.ReadAll(resp.Body)
					replies <- reply{resp.StatusCode, string(body), err}
				}()
				return nil
			}}
			secret, err := Login(t.Context(), client, store.Auth{Method: "oidc", CallbackPort: port}, ui)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if id, _ := secret.TokenID(); id != "tok-oidc" {
					t.Errorf("token = %q", id)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
			checkPortFree(t)

			got := <-replies
			if got.err != nil {
				t.Fatalf("browser did not get the page: %v", got.err)
			}
			if got.status != tt.status || !strings.Contains(got.body, tt.page) || !strings.HasSuffix(got.body, "</html>") {
				t.Errorf("status %d, page %q", got.status, got.body)
			}
		})
	}
}

// Browsers open spare connections and keep them; they must not delay the end
// of the login.
func TestOIDCIdleConnectionDoesNotDelayLogin(t *testing.T) {
	port := freePort(t)
	client := newTestClient(t, fakeOIDCVault(t, port))
	ui := UI{Err: io.Discard, OpenBrowser: func(u string) error {
		spare, err := net.Dial("tcp", fmt.Sprintf("localhost:%d", port))
		if err != nil {
			return err
		}
		t.Cleanup(func() { spare.Close() })
		go func() {
			if resp, err := http.Get(u); err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}}
	start := time.Now()
	if _, err := Login(t.Context(), client, store.Auth{Method: "oidc", CallbackPort: port}, ui); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > pageTimeout/2 {
		t.Errorf("login took %s", d)
	}
	checkPortFree(t)
}

// hangingBrowser requests the callback but never reads the reply. reading is
// closed once the first byte has arrived, so the server is sending the page.
func hangingBrowser(t *testing.T, port int, reading chan<- struct{}) UI {
	return UI{Err: io.Discard, OpenBrowser: func(string) error {
		conn, err := net.Dial("tcp", fmt.Sprintf("localhost:%d", port))
		if err != nil {
			return err
		}
		t.Cleanup(func() { conn.Close() })
		fmt.Fprint(conn, "GET /oidc/callback?state=st&code=cd HTTP/1.1\r\nHost: localhost\r\n\r\n")
		go func() {
			if _, err := io.ReadFull(conn, make([]byte, 1)); err == nil {
				close(reading)
			}
		}()
		return nil
	}}
}

// hugeError is larger than the socket buffers, so sending it blocks until the
// browser reads.
var hugeError = string(bytes.Repeat([]byte("x"), 32<<20))

func TestOIDCHangingBrowserDoesNotBlockLogin(t *testing.T) {
	old := pageTimeout
	pageTimeout = 200 * time.Millisecond
	t.Cleanup(func() { pageTimeout = old })

	port := freePort(t)
	client := newTestClient(t, callbackVault(port, "state=st&code=cd", vaultError(hugeError)))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	_, err := Login(ctx, client, store.Auth{Method: "oidc", CallbackPort: port}, hangingBrowser(t, port, make(chan struct{})))
	if ctx.Err() != nil {
		t.Fatal("login waited for a browser that does not read the page")
	}
	if err == nil || !strings.Contains(err.Error(), "xxx") {
		t.Error("the Vault error was not returned")
	}
	checkPortFree(t)
}

func TestOIDCCancelWhileSendingPage(t *testing.T) {
	old := pageTimeout
	pageTimeout = time.Minute
	t.Cleanup(func() { pageTimeout = old })

	port := freePort(t)
	client := newTestClient(t, callbackVault(port, "state=st&code=cd", vaultError(hugeError)))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reading := make(chan struct{})
	var cancelled time.Time
	go func() {
		<-reading
		cancelled = time.Now()
		cancel()
	}()
	_, err := Login(ctx, client, store.Auth{Method: "oidc", CallbackPort: port}, hangingBrowser(t, port, reading))
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatal("want a cancelled login")
	}
	if d := time.Since(cancelled); d > 5*time.Second {
		t.Errorf("cancel took %s", d)
	}
	checkPortFree(t)
}
