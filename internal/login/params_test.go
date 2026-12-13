package login

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/moexx399/vaultctx/internal/store"
)

func TestExpandParam(t *testing.T) {
	t.Setenv("FOO", "bar")
	t.Setenv("EMPTY", "")
	tests := []struct{ in, want string }{
		{"", ""},
		{"plain", "plain"},
		{"${FOO}", "bar"},
		{"x-${FOO}-y", "x-bar-y"},
		{"${FOO}${FOO}", "barbar"},
		{"${UNSET_VAULTCTX_TEST}", ""},
		{"${EMPTY}", ""},
		{"$FOO", "$FOO"},           // bare $VAR is literal
		{"pa$word", "pa$word"},     // lone $ is literal
		{"pa$$word", "pa$word"},    // $$ escapes a literal $
		{"$$${FOO}", "$bar"},       // escape then expansion
		{"$${FOO}", "${FOO}"},      // escaped ${ is not expanded
		{"trailing$", "trailing$"}, // $ at end
		{"${unterminated", "${unterminated"},
		{"${}", "${}"},
		{"$$$", "$$"},
	}
	for _, tt := range tests {
		if got := expandParam(tt.in); got != tt.want {
			t.Errorf("expandParam(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestLoginKeepsLiteralDollarInParams(t *testing.T) {
	t.Setenv("word", "SHOULD-NOT-APPEAR")
	t.Setenv("SECRET_ID", "sid")
	var got map[string]any
	client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&got)
		writeAuth(w, "tok")
	}))
	_, err := Login(context.Background(), client, store.Auth{
		Method: "approle",
		Params: map[string]string{"role_id": "pa$word", "secret_id": "${SECRET_ID}", "x": "a$$b"},
	}, UI{Err: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if got["role_id"] != "pa$word" || got["secret_id"] != "sid" || got["x"] != "a$b" {
		t.Errorf("login body = %v", got)
	}
}
