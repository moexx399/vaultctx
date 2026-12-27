package login

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/hashicorp/vault/api"
)

// minHidden is the length from which SafeError hides a value. Shorter ones
// would also match parts of ordinary words.
const minHidden = 4

var urlUserinfo = regexp.MustCompile(`://[^/\s"'<>]*@`)

// SafeError returns err, from a request to Vault or a login provider, as a
// short message for the user: the reason, without the request URL, URL
// queries, control characters or any of the hidden values. The original error
// is not wrapped. It returns nil for a nil err.
func SafeError(err error, hidden ...string) error {
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(printable(message(err)))
	msg = hiddenReplacer(hidden).Replace(msg)
	msg = urlUserinfo.ReplaceAllString(msg, "://")
	return errors.New(cutQueries(msg))
}

// cutQueries replaces URL queries and fragments that contain values. It scans
// by hand because a regular expression takes seconds on a very long message.
func cutQueries(s string) string {
	var b strings.Builder
	for {
		i := strings.IndexAny(s, "?#")
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		s = s[i:]
		end := strings.IndexAny(s, " \t\r\n\"'<>")
		if end < 0 {
			end = len(s)
		}
		if strings.Contains(s[:end], "=") {
			b.WriteString("?...")
		} else {
			b.WriteString(s[:end])
		}
		s = s[end:]
	}
}

// message returns err's text with the errors that contain a request URL, at
// any depth, replaced by their reason.
func message(err error) string {
	if err == context.DeadlineExceeded {
		return "request timed out"
	}
	var wrapped []error
	switch e := err.(type) {
	case *api.ResponseError:
		return responseMessage(e)
	case *url.Error:
		return urlMessage(e)
	case *json.SyntaxError:
		return "the response is not valid JSON: " + e.Error()
	case interface{ Unwrap() error }:
		wrapped = []error{e.Unwrap()}
	case interface{ Unwrap() []error }:
		wrapped = e.Unwrap()
	case interface{ WrappedErrors() []error }: // hashicorp/errwrap
		wrapped = e.WrappedErrors()
	}
	text := err.Error()
	for _, w := range wrapped {
		if w == nil || w.Error() == "" {
			continue
		}
		text = strings.ReplaceAll(text, w.Error(), message(w))
	}
	return text
}

func responseMessage(e *api.ResponseError) string {
	msg := strings.TrimSpace(fmt.Sprintf("Vault returned %d %s", e.StatusCode, http.StatusText(e.StatusCode)))
	var reasons []string
	for _, r := range e.Errors {
		if r = strings.TrimSpace(r); r != "" {
			reasons = append(reasons, r)
		}
	}
	if len(reasons) == 0 {
		return msg
	}
	return msg + ": " + strings.Join(reasons, "; ")
}

func urlMessage(e *url.Error) string {
	switch {
	case e.Err == nil:
		return "request failed"
	case e.Op == "parse":
		return "invalid URL: " + message(e.Err)
	case errors.Is(e.Err, io.EOF):
		return "the connection was closed without a response"
	case strings.HasPrefix(e.Err.Error(), "failed to parse Location header"):
		return "the server sent an invalid redirect"
	case errors.Is(e.Err, context.DeadlineExceeded):
		return message(context.DeadlineExceeded)
	case e.Timeout():
		return "request timed out: " + message(e.Err)
	}
	return message(e.Err)
}

// printable drops control and other unprintable characters, except line
// breaks and tabs.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) || r == '\n' || r == '\t' {
			return r
		}
		return -1
	}, s)
}

var percentEncoded = regexp.MustCompile(`%[0-9A-F]{2}`)

// hiddenReplacer replaces the values, also when they are encoded for a URL,
// JSON or HTML.
func hiddenReplacer(values []string) *strings.Replacer {
	var forms []string
	for _, v := range values {
		if len(v) < minHidden {
			continue
		}
		quoted, _ := json.Marshal(v)
		var plain strings.Builder
		enc := json.NewEncoder(&plain)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		encoded := []string{v, printable(v), unquote(string(quoted)), unquote(strings.TrimSpace(plain.String()))}
		for _, u := range []string{url.QueryEscape(v), url.PathEscape(v)} {
			encoded = append(encoded, u, percentEncoded.ReplaceAllStringFunc(u, strings.ToLower))
		}
		for _, e := range encoded {
			forms = append(forms, e, html.EscapeString(e))
		}
	}
	forms = slices.DeleteFunc(forms, func(f string) bool { return len(f) < minHidden })
	// Longest first, so a value that starts with another one is hidden whole.
	slices.SortFunc(forms, func(a, b string) int { return cmp.Or(cmp.Compare(len(b), len(a)), cmp.Compare(a, b)) })
	var pairs []string
	for _, f := range slices.Compact(forms) {
		pairs = append(pairs, f, "[hidden]")
	}
	return strings.NewReplacer(pairs...)
}

// unquote removes the quotes around a JSON string.
func unquote(s string) string {
	return strings.TrimSuffix(strings.TrimPrefix(s, `"`), `"`)
}

// publicFields are the login fields that may appear in messages.
var publicFields = []string{
	"role", "redirect_uri", "subscription_id", "resource_group_name", "vm_name", "vmss_name",
}

// hiddenFields returns the values of the login fields that must not appear in
// messages: all but the public ones, because param names depend on the method.
func hiddenFields(data map[string]any) []string {
	var values []string
	for k, v := range data {
		if s, ok := v.(string); ok && !slices.Contains(publicFields, k) {
			values = append(values, s)
		}
	}
	return values
}

// checkResponse returns why a login response can't be used: err, or what is
// missing in secret, with any warnings from Vault.
func checkResponse(secret *api.Secret, err error) error {
	if err == nil {
		if secret == nil {
			return errors.New("vault returned an empty login response")
		}
		if secret.Auth != nil && secret.Auth.MFARequirement != nil {
			return errors.New("login MFA is required by this auth method, which vaultctx does not support")
		}
		if id, _ := secret.TokenID(); id != "" {
			return nil
		}
		err = errors.New("vault login response contained no token")
	}
	if secret != nil && len(secret.Warnings) > 0 {
		return fmt.Errorf("%w (warning from Vault: %s)", err, strings.Join(secret.Warnings, "; "))
	}
	return err
}
