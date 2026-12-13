package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

func TestSwitchToReusesValidCachedToken(t *testing.T) {
	fv := newFakeVault(t)
	fv.addToken("hvs.cached", time.Hour, "token-alice", "default")
	ta := newTestApp(t, tokenContext("dev", fv.URL, nil))
	ta.saveToken(t, "dev", "hvs.cached", time.Hour)

	if err := ta.switchTo(context.Background(), "dev"); err != nil {
		t.Fatal(err)
	}
	if got := ta.state(t).Current; got != "dev" {
		t.Errorf("current = %q, want dev", got)
	}
	if got := ta.cachedToken(t, "dev"); got != "hvs.cached" {
		t.Errorf("cached token = %q, want hvs.cached", got)
	}
	if n := fv.count("GET /v1/auth/token/lookup-self"); n != 1 {
		t.Errorf("lookup-self calls = %d, want 1", n)
	}
	if strings.Contains(ta.errw.String(), "Logging in") {
		t.Errorf("unexpected login:\n%s", ta.errw)
	}
	if !strings.Contains(ta.errw.String(), `Switched to context "dev"`) {
		t.Errorf("missing switch message:\n%s", ta.errw)
	}
}

func TestSwitchToRejectedTokenLogsInAgain(t *testing.T) {
	fv := newFakeVault(t)
	fv.addToken("hvs.fresh", 2*time.Hour, "token-alice", "default")
	// The cached token is unknown to Vault, so lookup-self returns 403.
	ta := newTestApp(t, tokenContext("dev", fv.URL, map[string]string{"token": "hvs.fresh"}))
	ta.saveToken(t, "dev", "hvs.revoked", time.Hour)

	if err := ta.switchTo(context.Background(), "dev"); err != nil {
		t.Fatal(err)
	}
	if got := ta.cachedToken(t, "dev"); got != "hvs.fresh" {
		t.Errorf("cached token = %q, want hvs.fresh", got)
	}
	tok, _ := ta.st.LoadToken("dev")
	if d := time.Until(tok.ExpiresAt); d < time.Hour || d > 2*time.Hour {
		t.Errorf("expiry in %v, want about 2h", d)
	}
	for _, want := range []string{`Cached token for "dev" is no longer valid`, `Logging in to "dev"`} {
		if !strings.Contains(ta.errw.String(), want) {
			t.Errorf("stderr missing %q:\n%s", want, ta.errw)
		}
	}
}

func TestSwitchToRejectedTokenLogsInWithUserpass(t *testing.T) {
	fv := newFakeVault(t)
	fv.users["alice"] = "s3cret"
	ta := newTestApp(t, store.Context{
		Name: "corp", Address: fv.URL,
		Auth: store.Auth{Method: "userpass", Username: "alice"},
	})
	ta.saveToken(t, "corp", "hvs.revoked", time.Hour)
	var prompts []string
	ta.ui.ReadSecret = func(prompt string) (string, error) {
		prompts = append(prompts, prompt)
		return "s3cret", nil
	}

	if err := ta.switchTo(context.Background(), "corp"); err != nil {
		t.Fatal(err)
	}
	if len(prompts) != 1 || !strings.Contains(prompts[0], "alice") {
		t.Errorf("prompts = %q", prompts)
	}
	got := ta.cachedToken(t, "corp")
	if !strings.HasPrefix(got, "hvs.userpass-alice-") || !fv.hasToken(got) {
		t.Errorf("cached token = %q, want a fresh userpass token", got)
	}
	if n := fv.count("PUT /v1/auth/userpass/login/alice") + fv.count("POST /v1/auth/userpass/login/alice"); n != 1 {
		t.Errorf("userpass login calls = %d, want 1", n)
	}
}

func TestSwitchToFailsWhenLoginForbidden(t *testing.T) {
	fv := newFakeVault(t)
	fv.setStatus(403)
	ta := newTestApp(t, tokenContext("dev", fv.URL, map[string]string{"token": "hvs.fresh"}))
	ta.saveToken(t, "dev", "hvs.cached", time.Hour)

	// Every request fails with 403, including the token login itself.
	err := ta.switchTo(context.Background(), "dev")
	if err == nil || !strings.Contains(err.Error(), `login to "dev"`) {
		t.Fatalf("err = %v, want login failure", err)
	}
	if got := ta.state(t).Current; got != "" {
		t.Errorf("current = %q after failed login, want empty", got)
	}
}

func TestSwitchToUnreachableKeepsCachedToken(t *testing.T) {
	ta := newTestApp(t, tokenContext("dev", unreachableAddr(t), nil))
	ta.saveToken(t, "dev", "hvs.cached", time.Hour)

	if err := ta.switchTo(context.Background(), "dev"); err != nil {
		t.Fatal(err)
	}
	if got := ta.cachedToken(t, "dev"); got != "hvs.cached" {
		t.Errorf("cached token = %q, want hvs.cached", got)
	}
	if !strings.Contains(ta.errw.String(), "warning: could not verify cached token") {
		t.Errorf("missing warning:\n%s", ta.errw)
	}
	if got := ta.state(t).Current; got != "dev" {
		t.Errorf("current = %q, want dev", got)
	}
}

func TestSwitchPreviousAndCurrent(t *testing.T) {
	fv := newFakeVault(t)
	fv.addToken("hvs.a", time.Hour, "a")
	fv.addToken("hvs.b", time.Hour, "b")
	ta := newTestApp(t, tokenContext("a", fv.URL, nil), tokenContext("b", fv.URL, nil))
	ta.saveToken(t, "a", "hvs.a", time.Hour)
	ta.saveToken(t, "b", "hvs.b", time.Hour)
	ctx := context.Background()

	if err := ta.run(ctx, []string{"-c"}); err == nil {
		t.Error("-c with no current context: expected error")
	}
	for _, name := range []string{"a", "b"} {
		if err := ta.run(ctx, []string{name}); err != nil {
			t.Fatal(err)
		}
	}
	if got := ta.state(t); got != (store.State{Current: "b", Previous: "a"}) {
		t.Errorf("state = %+v", got)
	}
	if err := ta.run(ctx, []string{"-"}); err != nil {
		t.Fatal(err)
	}
	if got := ta.state(t); got != (store.State{Current: "a", Previous: "b"}) {
		t.Errorf("state after '-' = %+v", got)
	}
	ta.out.Reset()
	if err := ta.run(ctx, []string{"--current"}); err != nil {
		t.Fatal(err)
	}
	if got := ta.out.String(); got != "a\n" {
		t.Errorf("--current = %q, want a", got)
	}
	// $VAULTCTX_CONTEXT overrides the saved state for this shell.
	t.Setenv("VAULTCTX_CONTEXT", "b")
	ta.out.Reset()
	if err := ta.run(ctx, []string{"-c"}); err != nil {
		t.Fatal(err)
	}
	if got := ta.out.String(); got != "b\n" {
		t.Errorf("-c with VAULTCTX_CONTEXT=b = %q", got)
	}
}

func TestSwitchPreviousWithoutHistory(t *testing.T) {
	ta := newTestApp(t, tokenContext("a", "http://127.0.0.1:1", nil))
	if err := ta.run(context.Background(), []string{"-"}); err == nil || !strings.Contains(err.Error(), "no previous context") {
		t.Errorf("err = %v", err)
	}
}

func TestRenameUpdatesStateAndToken(t *testing.T) {
	ta := newTestApp(t, tokenContext("a", "http://a", nil), tokenContext("b", "http://b", nil))
	ta.setState(t, "a", "b")
	ta.saveToken(t, "a", "hvs.a", time.Hour)
	envFile := filepath.Join(t.TempDir(), "env")
	t.Setenv("VAULTCTX_ENV_FILE", envFile)

	if err := ta.run(context.Background(), []string{"alpha=a"}); err != nil {
		t.Fatal(err)
	}
	if got := ta.state(t); got != (store.State{Current: "alpha", Previous: "b"}) {
		t.Errorf("state = %+v", got)
	}
	cfg, err := ta.st.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Names(), ","); got != "alpha,b" {
		t.Errorf("contexts = %s", got)
	}
	if ta.cachedToken(t, "alpha") != "hvs.a" || ta.cachedToken(t, "a") != "" {
		t.Error("token was not moved to the new name")
	}
	// The active context was renamed, so the shell environment is refreshed.
	if env := readFile(t, envFile); !strings.Contains(env, "export VAULTCTX_CONTEXT='alpha';") {
		t.Errorf("env file:\n%s", env)
	}

	// Renaming the previous context updates Previous.
	if err := ta.run(context.Background(), []string{"beta=b"}); err != nil {
		t.Fatal(err)
	}
	if got := ta.state(t); got != (store.State{Current: "alpha", Previous: "beta"}) {
		t.Errorf("state = %+v", got)
	}

	for _, bad := range [][]string{{"beta=alpha"}, {"add=alpha"}, {"x=missing"}} {
		if err := ta.run(context.Background(), bad); err == nil {
			t.Errorf("rename %v: expected error", bad)
		}
	}
}

func TestDeleteUpdatesStateAndToken(t *testing.T) {
	ta := newTestApp(t,
		tokenContext("a", "http://a", nil),
		tokenContext("b", "http://b", nil),
		tokenContext("c", "http://c", nil),
	)
	ta.setState(t, "a", "b")
	ta.saveToken(t, "a", "hvs.a", time.Hour)
	ta.saveToken(t, "b", "hvs.b", time.Hour)
	envFile := filepath.Join(t.TempDir(), "env")
	t.Setenv("VAULTCTX_ENV_FILE", envFile)

	// Deleting a non-active context leaves the environment alone.
	if err := ta.run(context.Background(), []string{"-d", "b"}); err != nil {
		t.Fatal(err)
	}
	if got := ta.state(t); got != (store.State{Current: "a"}) {
		t.Errorf("state = %+v", got)
	}
	if ta.cachedToken(t, "b") != "" {
		t.Error("token for b was not deleted")
	}
	if _, err := os.Stat(envFile); !os.IsNotExist(err) {
		t.Errorf("env file written for non-active delete: %v", err)
	}

	// '.' deletes the active context and unsets the environment.
	if err := ta.run(context.Background(), []string{"-d", "."}); err != nil {
		t.Fatal(err)
	}
	if got := ta.state(t); got != (store.State{}) {
		t.Errorf("state = %+v", got)
	}
	if ta.cachedToken(t, "a") != "" {
		t.Error("token for a was not deleted")
	}
	cfg, err := ta.st.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Names(), ","); got != "c" {
		t.Errorf("contexts = %s", got)
	}
	env := readFile(t, envFile)
	for _, want := range []string{"unset VAULTCTX_CONTEXT;", "unset VAULT_ADDR;", "unset VAULT_TOKEN;"} {
		if !strings.Contains(env, want) {
			t.Errorf("env file missing %q:\n%s", want, env)
		}
	}

	if err := ta.run(context.Background(), []string{"-d", "missing"}); err == nil {
		t.Error("deleting a missing context: expected error")
	}
}

func TestExportEnvWritesFile(t *testing.T) {
	c := store.Context{
		Name: "prod", Address: "https://vault.example.com", Namespace: "admin",
		SkipVerify: true, Auth: store.Auth{Method: "token"},
	}
	ta := newTestApp(t, c)
	ta.saveToken(t, "prod", "hvs.it's", time.Hour)

	// Without VAULTCTX_ENV_FILE exportEnv is a no-op.
	if err := ta.exportEnv(&c); err != nil {
		t.Fatal(err)
	}

	envFile := filepath.Join(t.TempDir(), "env")
	t.Setenv("VAULTCTX_ENV_FILE", envFile)
	t.Setenv("VAULTCTX_SHELL", "sh")
	if err := ta.exportEnv(&c); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"export VAULTCTX_CONTEXT='prod';",
		"export VAULT_ADDR='https://vault.example.com';",
		`export VAULT_TOKEN='hvs.it'\''s';`,
		"export VAULT_NAMESPACE='admin';",
		"unset VAULT_CACERT;",
		"unset VAULT_CAPATH;",
		"unset VAULT_CLIENT_CERT;",
		"unset VAULT_CLIENT_KEY;",
		"export VAULT_SKIP_VERIFY='true';",
		"unset VAULT_TLS_SERVER_NAME;",
	}, "\n") + "\n"
	if got := readFile(t, envFile); got != want {
		t.Errorf("env file:\n%s\nwant:\n%s", got, want)
	}
	if info, err := os.Stat(envFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("env file mode = %v, %v", info.Mode().Perm(), err)
	}

	t.Setenv("VAULTCTX_SHELL", "fish")
	if err := ta.exportEnv(&c); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, envFile); !strings.Contains(got, "set -gx VAULT_ADDR 'https://vault.example.com';") {
		t.Errorf("fish env file:\n%s", got)
	}

	// An expired token is not exported.
	if err := ta.st.SaveToken("prod", &store.Token{Token: "hvs.old", ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VAULTCTX_SHELL", "")
	if err := ta.exportEnv(&c); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, envFile); !strings.Contains(got, "unset VAULT_TOKEN;") {
		t.Errorf("expired token exported:\n%s", got)
	}

	t.Setenv("VAULTCTX_SHELL", "tcsh")
	if err := ta.exportEnv(&c); err == nil {
		t.Error("unsupported shell: expected error")
	}
}

func TestSwitchToExportsEnv(t *testing.T) {
	fv := newFakeVault(t)
	fv.addToken("hvs.dev", time.Hour, "dev")
	ta := newTestApp(t, tokenContext("dev", fv.URL, nil))
	ta.saveToken(t, "dev", "hvs.dev", time.Hour)
	envFile := filepath.Join(t.TempDir(), "env")
	t.Setenv("VAULTCTX_ENV_FILE", envFile)

	if err := ta.switchTo(context.Background(), "dev"); err != nil {
		t.Fatal(err)
	}
	env := readFile(t, envFile)
	for _, want := range []string{"export VAULT_ADDR='" + fv.URL + "';", "export VAULT_TOKEN='hvs.dev';"} {
		if !strings.Contains(env, want) {
			t.Errorf("env file missing %q:\n%s", want, env)
		}
	}
	if strings.Contains(ta.errw.String(), "hint:") {
		t.Errorf("hint printed with shell integration:\n%s", ta.errw)
	}
}

func TestEnvCommand(t *testing.T) {
	ta := newTestApp(t, tokenContext("a", "http://a:8200", nil), tokenContext("b", "http://b:8200", nil))
	ta.saveToken(t, "b", "hvs.b", time.Hour)
	ctx := context.Background()

	// No current context: everything is unset.
	if err := ta.run(ctx, []string{"env"}); err != nil {
		t.Fatal(err)
	}
	if got := ta.out.String(); strings.Contains(got, "export") || !strings.Contains(got, "unset VAULT_ADDR;") {
		t.Errorf("env with no context:\n%s", got)
	}

	// Defaults to the saved current context, ignoring $VAULTCTX_CONTEXT.
	ta.setState(t, "a", "")
	t.Setenv("VAULTCTX_CONTEXT", "b")
	ta.out.Reset()
	if err := ta.run(ctx, []string{"env"}); err != nil {
		t.Fatal(err)
	}
	if got := ta.out.String(); !strings.Contains(got, "export VAULT_ADDR='http://a:8200';") || !strings.Contains(got, "unset VAULT_TOKEN;") {
		t.Errorf("env:\n%s", got)
	}

	ta.out.Reset()
	if err := ta.run(ctx, []string{"env", "--shell", "fish", "b"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"set -gx VAULT_ADDR 'http://b:8200';", "set -gx VAULT_TOKEN 'hvs.b';", "set -e VAULT_NAMESPACE;"} {
		if !strings.Contains(ta.out.String(), want) {
			t.Errorf("fish env missing %q:\n%s", want, ta.out)
		}
	}

	if err := ta.run(ctx, []string{"env", "missing"}); err == nil {
		t.Error("env for a missing context: expected error")
	}
	if err := ta.run(ctx, []string{"env", "--shell", "tcsh"}); err == nil {
		t.Error("env --shell tcsh: expected error")
	}
	if err := ta.run(ctx, []string{"env", "a", "b"}); err != errUsage {
		t.Errorf("env a b: err = %v, want usage", err)
	}
}

func TestLogoutRevokesToken(t *testing.T) {
	fv := newFakeVault(t)
	fv.addToken("hvs.dev", time.Hour, "dev")
	ta := newTestApp(t, tokenContext("dev", fv.URL, nil))
	ta.setState(t, "dev", "")
	ta.saveToken(t, "dev", "hvs.dev", time.Hour)

	if err := ta.run(context.Background(), []string{"logout"}); err != nil {
		t.Fatal(err)
	}
	if fv.hasToken("hvs.dev") {
		t.Error("token was not revoked")
	}
	if ta.cachedToken(t, "dev") != "" {
		t.Error("cached token was not deleted")
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
