// Command vaultctx switches between HashiCorp Vault contexts, kubectx-style,
// logging in with each context's auth method and caching its token.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/vault/api"

	"github.com/moexx399/vaultctx/internal/login"
	"github.com/moexx399/vaultctx/internal/shell"
	"github.com/moexx399/vaultctx/internal/store"
)

// version is set at build time by GoReleaser.
var version = "dev"

const usage = `vaultctx switches between HashiCorp Vault contexts.

USAGE:
  vaultctx                    list contexts (interactive picker if fzf is installed)
  vaultctx NAME               switch to NAME, logging in if it has no valid token
  vaultctx -                  switch to the previous context
  vaultctx -c, --current      print the current context
  vaultctx -d NAME...         delete contexts ('.' for the current one)
  vaultctx NEW=OLD            rename OLD to NEW ('.' for the current one)

  vaultctx add NAME --address URL [--method M] [flags]   add a context
  vaultctx edit               edit config.yaml in $VISUAL/$EDITOR, with validation
  vaultctx login [NAME] [--no-browser]
                              log in again and cache the new token
  vaultctx logout [NAME]      revoke and forget the cached token
  vaultctx status [NAME] [--json]
                              show a context and its token
  vaultctx env [NAME] [--shell bash|zsh|fish|pwsh]
                              print exports for VAULT_ADDR, VAULT_TOKEN, ...
  vaultctx exec NAME -- CMD [ARGS...]
                              run CMD with NAME's environment, logging in if
                              needed, without switching; exits with CMD's status
  vaultctx shell-init SHELL   print shell integration (bash, zsh, fish, pwsh)
  vaultctx version            print the version

Commands default to the active context: $VAULTCTX_CONTEXT if set, otherwise
the last context switched to. Run 'vaultctx add -h' for auth method flags.

Shell integration (add to your shell rc file) keeps the environment in sync:
  eval "$(vaultctx shell-init zsh)"
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:])
	stop()
	var exitErr *exitCodeError
	if errors.As(err, &exitErr) {
		os.Exit(exitErr.code)
	}
	if errors.Is(err, errUsage) {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

var errUsage = errors.New("usage")

func run(ctx context.Context, args []string) error {
	st, err := store.Default()
	if err != nil {
		return err
	}
	a := &app{
		st:   st,
		out:  os.Stdout,
		errw: os.Stderr,
		now:  time.Now,
		ui: login.UI{
			Err:         os.Stderr,
			ReadSecret:  readSecret,
			OpenBrowser: openBrowser,
		},
	}
	return a.run(ctx, args)
}

type app struct {
	st   *store.Store
	out  io.Writer
	errw io.Writer
	now  func() time.Time
	ui   login.UI
}

func (a *app) run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return a.list(ctx)
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "-h", "--help", "help":
		fmt.Fprint(a.out, usage)
		return nil
	case "version", "-v", "--version":
		fmt.Fprintln(a.out, version)
		return nil
	case "-c", "--current":
		return a.current()
	case "-d", "--delete":
		return a.delete(rest)
	case "add":
		return a.add(rest)
	case "edit":
		return a.edit(ctx, rest)
	case "login":
		return a.login(ctx, rest)
	case "logout":
		return a.withOptionalName(rest, func(name string) error { return a.logout(ctx, name) })
	case "status":
		return a.statusCmd(ctx, rest)
	case "env":
		return a.env(rest)
	case "exec":
		return a.execCmd(ctx, rest)
	case "shell-init":
		if len(rest) != 1 {
			return errUsage
		}
		script, err := shell.Init(rest[0])
		if err != nil {
			return err
		}
		fmt.Fprint(a.out, script)
		return nil
	}
	if len(rest) > 0 {
		return errUsage
	}
	switch {
	case cmd == "-":
		return a.switchPrevious(ctx)
	case strings.Contains(cmd, "="):
		newName, oldName, _ := strings.Cut(cmd, "=")
		return a.rename(oldName, newName)
	case strings.HasPrefix(cmd, "-"):
		return errUsage
	}
	return a.switchTo(ctx, cmd)
}

func (a *app) withOptionalName(args []string, fn func(string) error) error {
	if len(args) > 1 {
		return errUsage
	}
	if len(args) == 1 {
		return fn(args[0])
	}
	return fn("")
}

// active returns the context this shell is using: $VAULTCTX_CONTEXT when it
// names an existing context, otherwise the last one switched to.
func (a *app) active(cfg *store.Config, st *store.State) string {
	if name := os.Getenv("VAULTCTX_CONTEXT"); name != "" {
		if _, ok := cfg.Find(name); ok {
			return name
		}
	}
	return st.Current
}

// resolve loads config and state and finds the named context, where "" and
// "." mean the active context.
func (a *app) resolve(name string) (*store.Config, *store.State, *store.Context, error) {
	cfg, err := a.st.LoadConfig()
	if err != nil {
		return nil, nil, nil, err
	}
	st, err := a.st.LoadState()
	if err != nil {
		return nil, nil, nil, err
	}
	if name == "" || name == "." {
		name = a.active(cfg, st)
		if name == "" {
			return nil, nil, nil, errors.New("no current context; switch with 'vaultctx NAME'")
		}
	}
	c, ok := cfg.Find(name)
	if !ok {
		return nil, nil, nil, fmt.Errorf("no context named %q", name)
	}
	return cfg, st, c, nil
}

func (a *app) current() error {
	cfg, err := a.st.LoadConfig()
	if err != nil {
		return err
	}
	st, err := a.st.LoadState()
	if err != nil {
		return err
	}
	name := a.active(cfg, st)
	if name == "" {
		return errors.New("no current context")
	}
	fmt.Fprintln(a.out, name)
	return nil
}

func (a *app) switchTo(ctx context.Context, name string) error {
	cfg, st, c, err := a.resolve(name)
	if err != nil {
		return err
	}
	prev := a.active(cfg, st)
	if _, err := a.ensureToken(ctx, c, false); err != nil {
		return err
	}
	// Logging in can take minutes (OIDC), so only lock for the state update
	// and reload config and state to pick up concurrent changes.
	if err := a.locked(func() error {
		cfg, st, c, err = a.resolve(c.Name)
		if err != nil {
			return err
		}
		if from := a.active(cfg, st); from != c.Name {
			st.Previous = from
		}
		st.Current = c.Name
		return a.st.SaveState(st)
	}); err != nil {
		return err
	}
	if err := a.exportEnv(c); err != nil {
		return err
	}
	if prev != c.Name {
		if err := a.exportPrevious(prev); err != nil {
			return err
		}
	}
	fmt.Fprintf(a.errw, "Switched to context %q.\n", c.Name)
	if os.Getenv("VAULTCTX_ENV_FILE") == "" {
		fmt.Fprintln(a.errw, `hint: run 'eval "$(vaultctx env)"' to update this shell, or set up 'vaultctx shell-init'.`)
	}
	return nil
}

// switchPrevious switches to this shell's previous context
// ($VAULTCTX_PREVIOUS, when it names an existing context), otherwise to the
// context last switched away from in any shell.
func (a *app) switchPrevious(ctx context.Context) error {
	if name := os.Getenv(shell.PreviousVar); name != "" {
		cfg, err := a.st.LoadConfig()
		if err != nil {
			return err
		}
		if _, ok := cfg.Find(name); ok {
			return a.switchTo(ctx, name)
		}
	}
	st, err := a.st.LoadState()
	if err != nil {
		return err
	}
	if st.Previous == "" {
		return errors.New("no previous context")
	}
	return a.switchTo(ctx, st.Previous)
}

func (a *app) delete(names []string) error {
	if len(names) == 0 {
		return errUsage
	}
	unlock, err := a.st.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	cfg, err := a.st.LoadConfig()
	if err != nil {
		return err
	}
	st, err := a.st.LoadState()
	if err != nil {
		return err
	}
	// Resolve and validate every name before changing anything, so a bad
	// name leaves config, state and the token cache untouched.
	active := a.active(cfg, st)
	var targets []string
	for _, name := range names {
		if name == "." {
			if active == "" {
				return errors.New("no current context")
			}
			name = active
		}
		if _, ok := cfg.Find(name); !ok {
			return fmt.Errorf("no context named %q", name)
		}
		if !slices.Contains(targets, name) {
			targets = append(targets, name)
		}
	}
	cfg.Contexts = slices.DeleteFunc(cfg.Contexts, func(c store.Context) bool {
		return slices.Contains(targets, c.Name)
	})
	if slices.Contains(targets, st.Current) {
		st.Current = ""
	}
	if slices.Contains(targets, st.Previous) {
		st.Previous = ""
	}
	if err := a.st.SaveConfig(cfg); err != nil {
		return err
	}
	if err := a.st.SaveState(st); err != nil {
		return err
	}
	// Tokens go last: a leftover token file for a deleted context is
	// harmless, whereas a context without its token would force a login.
	var errs []error
	for _, name := range targets {
		if err := a.st.DeleteToken(name); err != nil {
			errs = append(errs, err)
		}
		fmt.Fprintf(a.errw, "Deleted context %q.\n", name)
	}
	errs = append(errs, a.forgetDeletedPrevious(cfg))
	if slices.Contains(targets, active) {
		errs = append(errs, a.exportEnv(nil))
	}
	return errors.Join(errs...)
}

func (a *app) rename(oldName, newName string) error {
	unlock, err := a.st.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	cfg, st, c, err := a.resolve(oldName)
	if err != nil {
		return err
	}
	oldName = c.Name
	if err := store.ValidateName(newName); err != nil {
		return err
	}
	if _, exists := cfg.Find(newName); exists {
		return fmt.Errorf("context %q already exists", newName)
	}
	wasActive := a.active(cfg, st) == oldName
	// Move the token first and roll it back if the config cannot be saved,
	// so a failure never leaves the token cached under the wrong name.
	if err := a.st.RenameToken(oldName, newName); err != nil {
		return err
	}
	c.Name = newName
	if err := a.st.SaveConfig(cfg); err != nil {
		if rbErr := a.st.RenameToken(newName, oldName); rbErr != nil {
			return errors.Join(err, fmt.Errorf("restore token for %q: %w", oldName, rbErr))
		}
		return err
	}
	if st.Current == oldName {
		st.Current = newName
	}
	if st.Previous == oldName {
		st.Previous = newName
	}
	if err := a.st.SaveState(st); err != nil {
		return err
	}
	fmt.Fprintf(a.errw, "Context %q renamed to %q.\n", oldName, newName)
	if os.Getenv(shell.PreviousVar) == oldName {
		if err := a.exportPrevious(newName); err != nil {
			return err
		}
	}
	if wasActive {
		return a.exportEnv(c)
	}
	return nil
}

// login parses `vaultctx login [NAME] [--no-browser]`.
func (a *app) login(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	noBrowser := fs.Bool("no-browser", false, "OIDC: print the login URL instead of opening a browser")
	fs.Usage = func() {
		fmt.Fprintln(a.errw, "Usage: vaultctx login [NAME] [--no-browser]")
		fs.PrintDefaults()
	}
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	switch {
	case fs.NArg() > 1, fs.NArg() == 1 && name != "":
		return errUsage
	case fs.NArg() == 1:
		name = fs.Arg(0)
	}
	return a.loginCmd(ctx, name, *noBrowser)
}

func (a *app) loginCmd(ctx context.Context, name string, noBrowser bool) error {
	cfg, st, c, err := a.resolve(name)
	if err != nil {
		return err
	}
	lc := *c // --no-browser applies to this login only; it is not saved.
	if noBrowser {
		lc.Auth.SkipBrowser = true
	}
	tok, err := a.ensureToken(ctx, &lc, true)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.errw, "Logged in to %q (%s).\n", c.Name, a.describeExpiry(tok))
	if a.active(cfg, st) == c.Name {
		return a.exportEnv(c)
	}
	return nil
}

func (a *app) logout(ctx context.Context, name string) error {
	cfg, st, c, err := a.resolve(name)
	if err != nil {
		return err
	}
	tok, err := a.st.LoadToken(c.Name)
	if err != nil {
		return err
	}
	if tok != nil && !tok.Expired(a.now()) {
		client, err := newClient(c)
		if err != nil {
			return err
		}
		client.SetToken(tok.Token)
		if err := client.Auth().Token().RevokeSelfWithContext(ctx, ""); err != nil {
			fmt.Fprintf(a.errw, "warning: could not revoke token: %v\n", login.SafeError(err, tok.Token))
		}
	}
	if err := a.locked(func() error { return a.st.DeleteToken(c.Name) }); err != nil {
		return err
	}
	fmt.Fprintf(a.errw, "Logged out of %q.\n", c.Name)
	if a.active(cfg, st) == c.Name {
		return a.exportEnv(c)
	}
	return nil
}

// Token states reported by status.
const (
	tokenNone       = "none"
	tokenValid      = "valid"
	tokenUnverified = "unverified"
)

// statusInfo is the machine-readable form of 'vaultctx status --json'.
type statusInfo struct {
	Context   string      `json:"context"`
	Address   string      `json:"address"`
	Namespace string      `json:"namespace"`
	Auth      statusAuth  `json:"auth"`
	Token     statusToken `json:"token"`
}

type statusAuth struct {
	Method string `json:"method"`
	Mount  string `json:"mount"`
	Role   string `json:"role"`
}

type statusToken struct {
	// State is none (no usable cached token), valid (Vault accepted it), or
	// unverified (cached, but the lookup failed; see Error).
	State string `json:"state"`
	// ExpiresAt is RFC 3339, or null when the token does not expire or
	// there is no token.
	ExpiresAt *string `json:"expires_at"`
	// TTLSeconds is the remaining lifetime (0 for tokens that never
	// expire), or null when there is no token.
	TTLSeconds  *int64   `json:"ttl_seconds"`
	DisplayName string   `json:"display_name"`
	Policies    []string `json:"policies"`
	Error       *string  `json:"error"`
}

func (a *app) statusCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	asJSON := fs.Bool("json", false, "print status as a JSON object")
	fs.Usage = func() {
		fmt.Fprintln(a.errw, "Usage: vaultctx status [NAME] [--json]")
		fs.PrintDefaults()
	}
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 1 || (name != "" && fs.NArg() > 0) {
		return errUsage
	}
	if fs.NArg() == 1 {
		name = fs.Arg(0)
	}
	info, err := a.statusInfo(ctx, name)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		return enc.Encode(info)
	}
	a.printStatus(info)
	return nil
}

func (a *app) statusInfo(ctx context.Context, name string) (*statusInfo, error) {
	_, _, c, err := a.resolve(name)
	if err != nil {
		return nil, err
	}
	info := &statusInfo{
		Context:   c.Name,
		Address:   c.Address,
		Namespace: c.Namespace,
		Auth:      statusAuth{Method: c.Auth.Method, Mount: c.Auth.MountPath(), Role: c.Auth.Role},
		Token:     statusToken{State: tokenNone, Policies: []string{}},
	}
	now := a.now()
	tok, err := a.st.LoadToken(c.Name)
	if err != nil {
		return nil, err
	}
	if tok == nil || tok.Expired(now) {
		return info, nil
	}
	client, err := newClient(c)
	if err != nil {
		return nil, err
	}
	client.SetToken(tok.Token)
	secret, err := client.Auth().Token().LookupSelfWithContext(ctx)
	if err != nil {
		msg := login.SafeError(err, tok.Token).Error()
		info.Token.State = tokenUnverified
		info.Token.Error = &msg
		info.Token.setExpiry(tok, now)
		return info, nil
	}
	ttl, _ := secret.TokenTTL()
	policies, _ := secret.TokenPolicies()
	info.Token.State = tokenValid
	info.Token.setExpiry(store.NewToken(tok.Token, ttl, now), now)
	info.Token.DisplayName, _ = secret.Data["display_name"].(string)
	if policies != nil {
		info.Token.Policies = policies
	}
	return info, nil
}

func (t *statusToken) setExpiry(tok *store.Token, now time.Time) {
	var ttl int64
	if !tok.ExpiresAt.IsZero() {
		s := tok.ExpiresAt.UTC().Format(time.RFC3339)
		t.ExpiresAt = &s
		ttl = int64(tok.ExpiresAt.Sub(now).Round(time.Second) / time.Second)
	}
	t.TTLSeconds = &ttl
}

func (a *app) printStatus(info *statusInfo) {
	w := a.out
	fmt.Fprintf(w, "Context:    %s\n", info.Context)
	fmt.Fprintf(w, "Address:    %s\n", info.Address)
	if info.Namespace != "" {
		fmt.Fprintf(w, "Namespace:  %s\n", info.Namespace)
	}
	authDesc := fmt.Sprintf("%s (mount %s", info.Auth.Method, info.Auth.Mount)
	if info.Auth.Role != "" {
		authDesc += ", role " + info.Auth.Role
	}
	fmt.Fprintf(w, "Auth:       %s)\n", authDesc)

	switch info.Token.State {
	case tokenNone:
		fmt.Fprintln(w, "Token:      none (run 'vaultctx login')")
	case tokenUnverified:
		fmt.Fprintf(w, "Token:      cached, but lookup failed: %s\n", *info.Token.Error)
	default:
		var exp store.Token
		if info.Token.ExpiresAt != nil {
			exp.ExpiresAt = a.now().Add(time.Duration(*info.Token.TTLSeconds) * time.Second)
		}
		fmt.Fprintf(w, "Token:      valid, %s\n", a.describeExpiry(&exp))
		fmt.Fprintf(w, "Identity:   %s\n", info.Token.DisplayName)
		fmt.Fprintf(w, "Policies:   %s\n", strings.Join(info.Token.Policies, ", "))
	}
}

func (a *app) describeExpiry(t *store.Token) string {
	if t.ExpiresAt.IsZero() {
		return "token does not expire"
	}
	return "token expires in " + t.ExpiresAt.Sub(a.now()).Round(time.Second).String()
}

// ensureToken returns a usable token for c, reusing the cached one unless
// force is set or Vault rejects it, and otherwise logging in and caching the
// result.
func (a *app) ensureToken(ctx context.Context, c *store.Context, force bool) (*store.Token, error) {
	client, err := newClient(c)
	if err != nil {
		return nil, err
	}
	if !force {
		tok, err := a.st.LoadToken(c.Name)
		if err != nil {
			return nil, err
		}
		if tok != nil && tok.Expired(a.now()) && tok.Renewable && !tok.PastExpiry(a.now()) {
			if renewed := a.renewToken(ctx, client, c, tok); renewed != nil {
				return renewed, nil
			}
		}
		if tok != nil && !tok.Expired(a.now()) {
			client.SetToken(tok.Token)
			_, err := client.Auth().Token().LookupSelfWithContext(ctx)
			var respErr *api.ResponseError
			switch {
			case err == nil:
				return tok, nil
			case errors.As(err, &respErr) && respErr.StatusCode == 403:
				fmt.Fprintf(a.errw, "Cached token for %q is no longer valid.\n", c.Name)
			default:
				// Keep working offline or when Vault is briefly unreachable.
				fmt.Fprintf(a.errw, "warning: could not verify cached token: %v\n", login.SafeError(err, tok.Token))
				return tok, nil
			}
		}
		client.SetToken("")
	}

	fmt.Fprintf(a.errw, "Logging in to %q (%s) with %s...\n", c.Name, c.Address, c.Auth.Method)
	secret, err := login.Login(ctx, client, c.Auth, a.ui)
	if err != nil {
		return nil, fmt.Errorf("login to %q: %w", c.Name, err)
	}
	id, _ := secret.TokenID()
	ttl, _ := secret.TokenTTL()
	tok := store.NewToken(id, ttl, a.now())
	tok.Renewable, _ = secret.TokenIsRenewable()
	if err := a.locked(func() error { return a.st.SaveToken(c.Name, tok) }); err != nil {
		return nil, err
	}
	return tok, nil
}

// locked runs fn while holding the store lock. Never call it with the lock
// already held, and keep interactive work (logins, editors) outside it.
func (a *app) locked(fn func() error) error {
	unlock, err := a.st.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// renewToken renews a cached token that is close to expiry with
// auth/token/renew-self and caches the new expiry. It returns nil, so the
// caller logs in again, if renewal fails or does not extend the token past
// the expiry margin (e.g. because it has reached its max TTL).
func (a *app) renewToken(ctx context.Context, client *api.Client, c *store.Context, tok *store.Token) *store.Token {
	client.SetToken(tok.Token)
	defer client.SetToken("")
	secret, err := client.Auth().Token().RenewSelfWithContext(ctx, 0)
	if err != nil {
		fmt.Fprintf(a.errw, "Could not renew token for %q: %v\n", c.Name, login.SafeError(err, tok.Token))
		return nil
	}
	ttl, err := secret.TokenTTL()
	if err != nil || ttl <= 0 {
		return nil
	}
	renewed := store.NewToken(tok.Token, ttl, a.now())
	renewed.Renewable, _ = secret.TokenIsRenewable()
	if !renewed.ExpiresAt.After(tok.ExpiresAt) || renewed.Expired(a.now()) {
		fmt.Fprintf(a.errw, "Token for %q has reached its maximum TTL.\n", c.Name)
		return nil
	}
	if err := a.locked(func() error { return a.st.SaveToken(c.Name, renewed) }); err != nil {
		fmt.Fprintf(a.errw, "warning: could not cache renewed token: %v\n", err)
	}
	fmt.Fprintf(a.errw, "Renewed token for %q (%s).\n", c.Name, a.describeExpiry(renewed))
	return renewed
}

// envVars returns the environment for c (nil c unsets everything).
func (a *app) envVars(c *store.Context) (map[string]string, error) {
	if c == nil {
		return nil, nil
	}
	vars := map[string]string{
		"VAULTCTX_CONTEXT":      c.Name,
		"VAULT_ADDR":            c.Address,
		"VAULT_NAMESPACE":       c.Namespace,
		"VAULT_CACERT":          expandHome(c.CACert),
		"VAULT_CLIENT_CERT":     expandHome(c.ClientCert),
		"VAULT_CLIENT_KEY":      expandHome(c.ClientKey),
		"VAULT_CAPATH":          expandHome(c.CAPath),
		"VAULT_TLS_SERVER_NAME": c.TLSServerName,
	}
	if c.SkipVerify {
		vars["VAULT_SKIP_VERIFY"] = "true"
	}
	tok, err := a.st.LoadToken(c.Name)
	if err != nil {
		return nil, err
	}
	if tok != nil && !tok.Expired(a.now()) {
		vars["VAULT_TOKEN"] = tok.Token
	}
	return vars, nil
}

// exportEnv updates the calling shell through the shell-init wrapper, which
// passes a file to source in $VAULTCTX_ENV_FILE. Without it this is a no-op.
func (a *app) exportEnv(c *store.Context) error {
	return a.appendEnvFile(func(w io.Writer, sh string) error {
		vars, err := a.envVars(c)
		if err != nil {
			return err
		}
		return shell.WriteEnv(w, sh, vars)
	})
}

// exportPrevious sets this shell's $VAULTCTX_PREVIOUS (unsets it if name is
// empty) through the shell-init wrapper, like exportEnv.
func (a *app) exportPrevious(name string) error {
	return a.appendEnvFile(func(w io.Writer, sh string) error {
		return shell.WriteVar(w, sh, shell.PreviousVar, name)
	})
}

// forgetDeletedPrevious unsets this shell's $VAULTCTX_PREVIOUS if it names a
// context that is no longer in cfg.
func (a *app) forgetDeletedPrevious(cfg *store.Config) error {
	if name := os.Getenv(shell.PreviousVar); name != "" {
		if _, ok := cfg.Find(name); !ok {
			return a.exportPrevious("")
		}
	}
	return nil
}

// appendEnvFile appends statements to $VAULTCTX_ENV_FILE, which the wrapper
// creates empty for each run and sources afterwards, so later statements
// override earlier ones.
func (a *app) appendEnvFile(write func(w io.Writer, sh string) error) error {
	path := os.Getenv("VAULTCTX_ENV_FILE")
	if path == "" {
		return nil
	}
	sh, err := shell.Normalize(os.Getenv("VAULTCTX_SHELL"))
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if err := write(f, sh); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// vaultClientEnv lists the variables the Vault API client reads that would
// override a context's settings.
var vaultClientEnv = []string{
	"VAULT_ADDR", "VAULT_AGENT_ADDR", "VAULT_TOKEN", "VAULT_NAMESPACE",
	"VAULT_CACERT", "VAULT_CAPATH", "VAULT_CLIENT_CERT", "VAULT_CLIENT_KEY",
	"VAULT_SKIP_VERIFY", "VAULT_TLS_SERVER_NAME", "VAULT_WRAP_TTL",
}

// newClient builds a Vault client from the context alone, ignoring VAULT_*
// variables a previously active context exported into this environment.
func newClient(c *store.Context) (*api.Client, error) {
	for _, k := range vaultClientEnv {
		os.Unsetenv(k)
	}
	cfg := api.DefaultConfig()
	if cfg.Error != nil {
		return nil, cfg.Error
	}
	cfg.Address = c.Address
	if err := cfg.ConfigureTLS(&api.TLSConfig{
		CACert:        expandHome(c.CACert),
		ClientCert:    expandHome(c.ClientCert),
		ClientKey:     expandHome(c.ClientKey),
		Insecure:      c.SkipVerify,
		CAPath:        expandHome(c.CAPath),
		TLSServerName: c.TLSServerName,
	}); err != nil {
		return nil, err
	}
	client, err := api.NewClient(cfg)
	if err != nil {
		return nil, login.SafeError(err)
	}
	client.SetToken("")
	if c.Namespace != "" {
		client.SetNamespace(c.Namespace)
	}
	return client, nil
}
