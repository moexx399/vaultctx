package main

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

func newTLSTestApp(t *testing.T) (*app, *strings.Builder) {
	t.Helper()
	var out strings.Builder
	return &app{
		st:   &store.Store{Dir: t.TempDir()},
		out:  &out,
		errw: io.Discard,
		now:  time.Now,
	}, &out
}

func TestAddCAPathAndTLSServerNameExported(t *testing.T) {
	a, out := newTLSTestApp(t)
	ctx := context.Background()
	if err := a.run(ctx, []string{"add", "tls", "--address", "https://vault.example.com",
		"--ca-path", "/etc/vault/cas", "--tls-server-name", "vault.internal"}); err != nil {
		t.Fatal(err)
	}
	if err := a.run(ctx, []string{"add", "plain", "--address", "https://vault.example.com"}); err != nil {
		t.Fatal(err)
	}

	if err := a.run(ctx, []string{"env", "tls"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"export VAULT_CAPATH='/etc/vault/cas';",
		"export VAULT_TLS_SERVER_NAME='vault.internal';",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("env tls missing %q:\n%s", want, out)
		}
	}

	// A context without them unsets both, so they don't leak across contexts.
	out.Reset()
	if err := a.run(ctx, []string{"env", "--shell", "fish", "plain"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"set -e VAULT_CAPATH;", "set -e VAULT_TLS_SERVER_NAME;"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("env plain missing %q:\n%s", want, out)
		}
	}
}

func TestNewClientUsesCAPathAndTLSServerName(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"initialized":true,"sealed":false,"standby":false}`)
	}))
	defer srv.Close()
	caDir := t.TempDir()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(caDir, "ca.pem"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// The httptest certificate is valid for example.com (and the loopback
	// IPs), so a wrong server name must fail verification while example.com
	// succeeds, proving both settings reach the client.
	c := &store.Context{Name: "tls", Address: srv.URL, CAPath: caDir, TLSServerName: "wrong.invalid"}
	client, err := newClient(c)
	if err != nil {
		t.Fatal(err)
	}
	client.SetMaxRetries(0)
	if _, err := client.Sys().HealthWithContext(context.Background()); err == nil {
		t.Fatal("expected a certificate name mismatch for tls_server_name wrong.invalid")
	}

	c.TLSServerName = "example.com"
	if client, err = newClient(c); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sys().HealthWithContext(context.Background()); err != nil {
		t.Fatalf("health over TLS: %v", err)
	}
}
