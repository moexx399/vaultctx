package login

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moexx399/vaultctx/internal/store"
)

func writeTemp(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResolveParam(t *testing.T) {
	dir := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // os.UserHomeDir on Windows
	t.Setenv("TOKDIR", dir)
	t.Setenv("FOO", "bar")
	tok := writeTemp(t, dir, "token", "eyJhbGci.payload.sig\n")
	writeTemp(t, dir, "crlf", "value\r\n\r\n")
	writeTemp(t, dir, "raw", "${FOO}@x\n")
	writeTemp(t, home, "jwt", "home-jwt\n")

	tests := []struct{ in, want string }{
		{"@" + tok, "eyJhbGci.payload.sig"},
		{"@${TOKDIR}/token", "eyJhbGci.payload.sig"}, // path is expanded first
		{"@" + filepath.Join(dir, "crlf"), "value"},
		{"@" + filepath.Join(dir, "raw"), "${FOO}@x"}, // contents not expanded
		{"@~/jwt", "home-jwt"},
		{"@@literal", "@literal"},
		{"@@${FOO}", "@bar"},
		{"no@at", "no@at"},
		{"${FOO}", "bar"},
	}
	for _, tt := range tests {
		got, err := resolveParam(tt.in)
		if err != nil {
			t.Errorf("resolveParam(%q): %v", tt.in, err)
			continue
		}
		if got != tt.want {
			t.Errorf("resolveParam(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}

	for _, in := range []string{"@", "@" + filepath.Join(dir, "missing")} {
		if _, err := resolveParam(in); err == nil {
			t.Errorf("resolveParam(%q): expected error", in)
		}
	}
}

func TestLoginReadsParamFromFile(t *testing.T) {
	tok := writeTemp(t, t.TempDir(), "token", "sa-token\n")
	var got map[string]any
	client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/kubernetes/login" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&got)
		writeAuth(w, "tok-k8s")
	}))
	_, err := Login(context.Background(), client, store.Auth{
		Method: "kubernetes", Role: "app", Params: map[string]string{"jwt": "@" + tok},
	}, UI{Err: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if got["jwt"] != "sa-token" || got["role"] != "app" {
		t.Errorf("login body = %v", got)
	}
}

func TestLoginParamFileMissing(t *testing.T) {
	client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("login request sent despite unreadable param file")
	}))
	_, err := Login(context.Background(), client, store.Auth{
		Method: "jwt", Params: map[string]string{"jwt": "@" + filepath.Join(t.TempDir(), "nope")},
	}, UI{Err: io.Discard})
	if err == nil || !strings.Contains(err.Error(), `param "jwt"`) {
		t.Errorf("err = %v", err)
	}
}
