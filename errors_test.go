package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

// TestMain runs vaultctx itself when a test starts this binary with
// VAULTCTX_TEST_MAIN set, to check the output and exit code of main.
func TestMain(m *testing.M) {
	if os.Getenv("VAULTCTX_TEST_MAIN") != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const (
	markToken    = "hvs.token-MARK-1"
	markPassword = `pass"MARK 2%`
)

// quotingVault fails every request and quotes the request in the reason.
func quotingVault(t *testing.T, status int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fakeVaultError(w, status, fmt.Sprintf("the reason %s %s", r.Header.Get("X-Vault-Token"), body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func checkShort(t *testing.T, text, reason string) {
	t.Helper()
	if !strings.Contains(text, reason) {
		t.Errorf("output does not say %q:\n%s", reason, text)
	}
	if strings.Contains(text, "MARK") || strings.Contains(text, "/v1/") {
		t.Errorf("output is not short:\n%s", text)
	}
}

// Commands that go on with a cached token report why Vault did not accept it.
func TestTokenErrorsAreShort(t *testing.T) {
	for _, vault := range []struct {
		name, addr, reason string
	}{
		{"400", quotingVault(t, 400), "400 Bad Request: the reason"},
		{"500", quotingVault(t, 500), "500 Internal Server Error: the reason"},
		{"refused", "http://127.0.0.1:1", "refused"},
	} {
		for _, args := range [][]string{
			{"status", "dev"}, {"status", "dev", "--json"}, {"logout", "dev"}, {"dev"},
		} {
			t.Run(vault.name+"/"+strings.Join(args, " "), func(t *testing.T) {
				ta := newTestApp(t, tokenContext("dev", vault.addr, nil))
				ta.saveToken(t, "dev", markToken, time.Hour)
				if err := ta.run(t.Context(), args); err != nil {
					t.Fatal(err)
				}
				checkShort(t, ta.out.String()+ta.errw.String(), vault.reason)
			})
		}
		t.Run(vault.name+"/renew", func(t *testing.T) {
			ta := newTestApp(t, tokenContext("dev", vault.addr, map[string]string{"token": markToken}))
			// Not expired yet, but close enough to be renewed.
			tok := store.NewToken(markToken, time.Hour, time.Now().Add(10*time.Second-time.Hour))
			tok.Renewable = true
			if err := ta.st.SaveToken("dev", tok); err != nil {
				t.Fatal(err)
			}
			err := ta.run(t.Context(), []string{"dev"})
			if err == nil {
				t.Fatal("login succeeded")
			}
			checkShort(t, ta.errw.String(), "Could not renew token")
			checkShort(t, ta.errw.String(), vault.reason)
			checkShort(t, err.Error(), vault.reason)
		})
	}
}

// The real main prints the reason and exits with code 1.
func TestFailedLoginOutput(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, auth := range []store.Auth{
		{Method: "token"},
		{Method: "userpass", Username: "alice"},
		{Method: "userpass", Username: "alice", Params: map[string]string{"password": markPassword}},
		{Method: "jwt", Params: map[string]string{"jwt": markToken}},
	} {
		for _, vault := range []struct{ addr, reason string }{
			{quotingVault(t, 403), "403 Forbidden: the reason"},
			{"http://127.0.0.1:1", "refused"},
		} {
			t.Run(auth.Method+"/"+vault.reason, func(t *testing.T) {
				ta := newTestApp(t, store.Context{Name: "dev", Address: vault.addr, Auth: auth})
				input := markPassword
				if auth.Method == "token" {
					input = markToken
				}
				cmd := exec.Command(exe, "login", "dev")
				cmd.Env = append(os.Environ(), "VAULTCTX_TEST_MAIN=1", "VAULTCTX_HOME="+ta.st.Dir)
				cmd.Stdin = strings.NewReader(input + "\n")
				out, err := cmd.CombinedOutput()
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
					t.Errorf("err = %v, want exit code 1", err)
				}
				checkShort(t, string(out), vault.reason)
				for _, v := range []string{markToken, markPassword} {
					quoted, _ := json.Marshal(v)
					for _, form := range []string{v, url.QueryEscape(v), string(quoted)} {
						if strings.Contains(string(out), form) {
							t.Errorf("output contains %q:\n%s", form, out)
						}
					}
				}
			})
		}
	}
}
