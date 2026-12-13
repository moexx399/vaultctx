package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

// papercutsApp returns an app backed by a temporary store with HOME pointed
// at a temporary directory.
func papercutsApp(t *testing.T) (*app, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("VAULTCTX_ENV_FILE", "")
	t.Setenv("VAULTCTX_CONTEXT", "")
	var out, errw bytes.Buffer
	return &app{
		st:   &store.Store{Dir: t.TempDir()},
		out:  &out,
		errw: &errw,
		now:  time.Now,
	}, home
}

func TestAddAcceptsNameAnywhere(t *testing.T) {
	for _, args := range [][]string{
		{"foo", "--address", "https://v:8200", "--method", "userpass"},
		{"--address", "https://v:8200", "foo"},
		{"--address", "https://v:8200", "foo", "--method", "userpass"},
		{"--address=https://v:8200", "--skip-verify", "foo"},
	} {
		a, _ := papercutsApp(t)
		if err := a.add(args); err != nil {
			t.Fatalf("add %q: %v", args, err)
		}
		cfg, err := a.st.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		c, ok := cfg.Find("foo")
		if !ok || c.Address != "https://v:8200" {
			t.Errorf("add %q: got %+v", args, cfg.Contexts)
		}
		if strings.Contains(strings.Join(args, " "), "userpass") && c.Auth.Method != "userpass" {
			t.Errorf("add %q: method = %q, want userpass", args, c.Auth.Method)
		}
	}
}

func TestAddRejectsExtraNames(t *testing.T) {
	for _, args := range [][]string{
		{"foo", "--address", "https://v", "bar"},
		{"--address", "https://v", "foo", "bar"},
		{"--address", "https://v"},
	} {
		a, _ := papercutsApp(t)
		if err := a.add(args); err == nil {
			t.Errorf("add %q: expected an error", args)
		}
	}
}

func TestAddExpandsHomeInPaths(t *testing.T) {
	a, home := papercutsApp(t)
	err := a.add([]string{"foo", "--address", "https://v",
		"--ca-cert", "~/ca.pem", "--client-cert=~/certs/c.pem", "--client-key", "~/k.pem"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := a.st.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	c, _ := cfg.Find("foo")
	if want := filepath.Join(home, "ca.pem"); c.CACert != want {
		t.Errorf("ca cert = %q, want %q", c.CACert, want)
	}
	if want := filepath.Join(home, "certs", "c.pem"); c.ClientCert != want {
		t.Errorf("client cert = %q, want %q", c.ClientCert, want)
	}
	if want := filepath.Join(home, "k.pem"); c.ClientKey != want {
		t.Errorf("client key = %q, want %q", c.ClientKey, want)
	}
}

func TestExpandHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for in, want := range map[string]string{
		"":            "",
		"~":           home,
		"~/a/b.pem":   filepath.Join(home, "a", "b.pem"),
		"/abs/~/x":    "/abs/~/x",
		"rel/x":       "rel/x",
		"~other/x":    "~other/x",
		"file~/x.pem": "file~/x.pem",
	} {
		if got := expandHome(in); got != want {
			t.Errorf("expandHome(%q) = %q, want %q", in, got, want)
		}
	}
}

// A hand-edited config with "~/ca.pem" must work when building the client
// and in the exported environment.
func TestTildePathsInConfigAreExpandedAtUse(t *testing.T) {
	a, home := papercutsApp(t)
	writeTestCA(t, filepath.Join(home, "ca.pem"))
	c := &store.Context{Name: "foo", Address: "https://v", CACert: "~/ca.pem", Auth: store.Auth{Method: "token"}}
	if _, err := newClient(c); err != nil {
		t.Fatalf("newClient: %v", err)
	}
	vars, err := a.envVars(c)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, "ca.pem"); vars["VAULT_CACERT"] != want {
		t.Errorf("VAULT_CACERT = %q, want %q", vars["VAULT_CACERT"], want)
	}
}

func TestDeleteDotWithoutCurrentContext(t *testing.T) {
	a, _ := papercutsApp(t)
	if err := a.add([]string{"foo", "--address", "https://v"}); err != nil {
		t.Fatal(err)
	}
	err := a.delete([]string{"."})
	if err == nil || err.Error() != "no current context" {
		t.Fatalf("got %v, want 'no current context'", err)
	}
	cfg, _ := a.st.LoadConfig()
	if len(cfg.Contexts) != 1 {
		t.Errorf("contexts were modified: %+v", cfg.Contexts)
	}
}

func writeTestCA(t *testing.T, path string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}
