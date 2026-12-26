package login

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/moexx399/vaultctx/internal/store"
)

func TestOIDCRefusesUnexpectedLoginURL(t *testing.T) {
	old := oidcTimeout
	oidcTimeout = 200 * time.Millisecond
	t.Cleanup(func() { oidcTimeout = old })

	for _, authURL := range []string{
		"file:///etc/hosts",
		"file://host.example/share/file",
		"javascript:alert(1)",
		"//host.example/share",
		`\\host.example\share`,
		"/authorize",
		"idp.example.com/authorize",
		"-flag",
		"ftp://idp.example.com/",
		"https:",
		"https:idp.example.com",
		"https:///authorize",
		"https://:443/authorize",
		"http://idp.example.com/authorize",
		"http://localhost.example.com/",
		"http://localhost@idp.example.com/",
		"http://10.0.0.1/",
		"http://0.0.0.0/",
		"https://idp.example.com/\x1b[2J",
		"https://idp.example.com/#\x1b]0;x\x07",
		"https://idp.example.com/\u009b2J",
		"https://idp.example.com/\u202egro",
		"https://idp.example.com/a b",
		"https://idp.example.com/a\nb",
		"file:///\x1b[2J\u009b\u202e",
	} {
		for _, skipBrowser := range []bool{false, true} {
			t.Run(fmt.Sprintf("%q skip=%v", authURL, skipBrowser), func(t *testing.T) {
				client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"auth_url": authURL}})
				}))
				var printed strings.Builder
				ui := UI{Err: &printed, OpenBrowser: func(u string) error {
					t.Errorf("OpenBrowser called with %q", u)
					return nil
				}}
				_, err := Login(context.Background(), client, store.Auth{Method: "oidc", CallbackPort: freePort(t), SkipBrowser: skipBrowser}, ui)
				if err == nil || !strings.Contains(err.Error(), "login URL") {
					t.Fatalf("err = %v, want the login URL refused", err)
				}
				if strings.ContainsFunc(err.Error(), func(r rune) bool { return !unicode.IsPrint(r) }) {
					t.Errorf("unprintable character in error %q", err)
				}
				if printed.Len() > 0 {
					t.Errorf("printed %q", printed.String())
				}
			})
		}
	}
}

func TestCheckLoginURLAccepts(t *testing.T) {
	for _, u := range []string{
		"https://idp.example.com/authorize?client_id=a&redirect_uri=http%3A%2F%2Flocalhost%3A8250&scope=openid+email#top",
		"HTTPS://idp.example.com",
		"https://10.0.0.1:8443/authorize",
		"https://bücher.example/anmelden",
		"http://localhost:8080/authorize",
		"http://LOCALHOST/authorize",
		"http://127.0.0.1:8080/authorize",
		"http://127.1.2.3/",
		"http://[::1]:8080/authorize",
	} {
		if err := checkLoginURL(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}
