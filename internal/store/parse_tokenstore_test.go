package store

import (
	"strings"
	"testing"
)

// ParseConfig (used by `vaultctx edit`) must apply the same token_store
// validation as LoadConfig.
func TestParseConfigValidatesTokenStore(t *testing.T) {
	for _, ok := range []string{"", "token_store: file\n", "token_store: keychain\n"} {
		if _, err := ParseConfig([]byte(ok)); err != nil {
			t.Errorf("ParseConfig(%q) = %v, want nil", ok, err)
		}
	}
	_, err := ParseConfig([]byte("token_store: vault\n"))
	if err == nil || !strings.Contains(err.Error(), "unknown token_store") {
		t.Errorf("ParseConfig(token_store: vault) = %v, want unknown token_store error", err)
	}
}
