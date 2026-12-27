package login

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/hashicorp/vault/api"

	"github.com/moexx399/vaultctx/internal/store"
)

const defaultOIDCPort = 8250

// oidcTimeout bounds how long oidcLogin waits for the browser to complete
// the login, e.g. when the tab is closed. A variable so tests can shorten it.
var oidcTimeout = 5 * time.Minute

// pageTimeout bounds how long the callback waits for the browser to take the
// result page. A variable so tests can change it.
var pageTimeout = 2 * time.Second

// listen opens the callback listener. A variable so tests can slow it down.
var listen = net.Listen

type callbackResult struct {
	secret *api.Secret
	err    error
}

// checkLoginURL accepts only a login URL that belongs in a browser: https
// with a host, or http on this computer, made of printable characters.
func checkLoginURL(raw string) error {
	u, err := url.Parse(raw)
	printable := !strings.ContainsFunc(raw, func(r rune) bool { return !unicode.IsPrint(r) || r == ' ' })
	if err == nil && printable && u.Hostname() != "" {
		if u.Scheme == "https" || u.Scheme == "http" && isLoopback(u.Hostname()) {
			return nil
		}
	}
	return fmt.Errorf("refusing the login URL from Vault: want an https URL (or http on localhost), got %+q", raw)
}

// quotedQuery returns the query and fragment of raw the way checkLoginURL
// quotes them in its error.
func quotedQuery(raw string) string {
	i := strings.IndexAny(raw, "?#")
	if i < 0 {
		return ""
	}
	q := fmt.Sprintf("%+q", raw[i+1:])
	return q[1 : len(q)-1]
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

// oidcLogin performs the same browser flow as `vault login -method=oidc`:
// request an auth URL, open it, and exchange the redirect on a local
// callback listener for a Vault token.
// The callback listens on a.ListenAddress and Vault redirects to
// a.CallbackHost (both default to localhost), so a login on a remote host can
// be completed through an SSH port forward.
func oidcLogin(ctx context.Context, client *api.Client, mount string, a store.Auth, data map[string]any, ui UI) (*api.Secret, error) {
	port := a.CallbackPort
	if port == 0 {
		port = defaultOIDCPort
	}
	listenAddr := cmp.Or(a.ListenAddress, "localhost")
	callbackHost := cmp.Or(a.CallbackHost, "localhost")
	ln, err := listen("tcp", net.JoinHostPort(listenAddr, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("start OIDC callback listener: %w", err)
	}
	defer ln.Close()

	nonceBytes := make([]byte, 20)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(nonceBytes)

	role := a.Role
	data["role"] = role
	data["redirect_uri"] = (&url.URL{
		Scheme: "http",
		Host:   net.JoinHostPort(callbackHost, strconv.Itoa(port)),
		Path:   "/oidc/callback",
	}).String()
	data["client_nonce"] = nonce
	secret, err := client.Logical().WriteWithContext(ctx, "auth/"+mount+"/oidc/auth_url", data)
	if err != nil {
		return nil, fmt.Errorf("request OIDC auth URL: %w", err)
	}
	var authURL string
	if secret != nil {
		authURL, _ = secret.Data["auth_url"].(string)
	}
	if authURL == "" {
		return secret, fmt.Errorf("vault returned no OIDC auth URL; check that %s is an allowed_redirect_uri for role %q", data["redirect_uri"], role)
	}
	if err := checkLoginURL(authURL); err != nil {
		return nil, SafeError(err, quotedQuery(authURL))
	}

	results := make(chan callbackResult, 1)
	var once sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("/oidc/callback", func(w http.ResponseWriter, r *http.Request) {
		// Providers using response_mode=form_post POST the parameters.
		_ = r.ParseForm()
		var res callbackResult
		switch {
		case r.Form.Get("error") != "":
			res.err = fmt.Errorf("OIDC provider error: %s %s", r.Form.Get("error"), r.Form.Get("error_description"))
		case r.Form.Get("state") == "":
			// Not a redirect from the provider (a prefetch, reload or stray
			// local request): reject it without ending the login.
			http.Error(w, "missing state", http.StatusBadRequest)
			return
		default:
			q := map[string][]string{
				"state":        {r.Form.Get("state")},
				"code":         {r.Form.Get("code")},
				"id_token":     {r.Form.Get("id_token")},
				"client_nonce": {nonce},
			}
			res.secret, res.err = client.Logical().ReadWithDataWithContext(ctx, "auth/"+mount+"/oidc/callback", q)
			res.err = checkResponse(res.secret, res.err)
		}
		status := http.StatusOK
		page := "<html><body><h2>Vault login succeeded</h2><p>You can close this window.</p></body></html>"
		if res.err != nil {
			res.secret = nil
			res.err = SafeError(res.err, r.Form.Get("state"), r.Form.Get("code"), r.Form.Get("id_token"), nonce)
			status = http.StatusBadRequest
			page = fmt.Sprintf("<html><body><h2>Vault login failed</h2><pre>%s</pre></body></html>", html.EscapeString(res.err.Error()))
		}
		// Reporting the result stops the server, so send the whole page first.
		// The length lets the browser see that the page is complete, and the
		// deadline keeps a browser that doesn't read it from blocking the login.
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(pageTimeout))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(page)))
		w.Header().Set("Connection", "close")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, page)
		_ = rc.Flush()
		once.Do(func() { results <- res })
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	defer srv.Close()

	if a.SkipBrowser {
		fmt.Fprintf(ui.Err, "Complete the login by visiting this URL in a browser:\n\n    %s\n\n", authURL)
		fmt.Fprintf(ui.Err, "Waiting for the OIDC callback on %s.\n", ln.Addr())
	} else {
		fmt.Fprintf(ui.Err, "Complete the login in your browser. If it did not open, visit:\n\n    %s\n\n", authURL)
		if err := ui.OpenBrowser(authURL); err != nil {
			fmt.Fprintf(ui.Err, "warning: could not open browser: %v\n", err)
		}
	}

	timer := time.NewTimer(oidcTimeout)
	defer timer.Stop()
	select {
	case res := <-results:
		return res.secret, res.err
	case <-timer.C:
		return nil, fmt.Errorf("timed out after %s waiting for the OIDC login to complete in the browser", oidcTimeout)
	case <-ctx.Done():
		return nil, errors.New("OIDC login cancelled")
	}
}
