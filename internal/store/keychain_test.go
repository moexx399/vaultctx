package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

func newKeychainStore(t *testing.T) *Store {
	t.Helper()
	keyring.MockInit()
	s := &Store{Dir: t.TempDir()}
	if err := os.WriteFile(s.ConfigPath(), []byte("token_store: keychain\ncontexts: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestKeychainTokenStore(t *testing.T) {
	s := newKeychainStore(t)
	now := time.Now()
	if tok, err := s.LoadToken("prod"); tok != nil || err != nil {
		t.Fatalf("LoadToken before save = %v, %v", tok, err)
	}
	if err := s.SaveToken("prod", NewToken("hvs.x", time.Hour, now)); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Tokens.(*KeychainTokens); !ok {
		t.Fatalf("token store = %T, want *KeychainTokens", s.Tokens)
	}
	if _, err := os.Stat(filepath.Join(s.Dir, "tokens")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("keychain store wrote to the tokens directory: %v", err)
	}
	if raw, err := keyring.Get(KeychainService, s.Dir+"/prod"); err != nil || raw == "" {
		t.Errorf("keyring entry = %q, %v", raw, err)
	}
	tok, err := s.LoadToken("prod")
	if err != nil || tok == nil || tok.Token != "hvs.x" || !tok.ExpiresAt.Equal(now.Add(time.Hour).UTC()) {
		t.Fatalf("LoadToken = %+v, %v", tok, err)
	}

	if err := s.RenameToken("prod", "live"); err != nil {
		t.Fatal(err)
	}
	if tok, _ := s.LoadToken("prod"); tok != nil {
		t.Error("old name still has a token after rename")
	}
	if tok, _ := s.LoadToken("live"); tok == nil || tok.Token != "hvs.x" {
		t.Errorf("renamed token = %+v", tok)
	}
	if err := s.RenameToken("missing", "other"); err != nil {
		t.Errorf("renaming a missing token: %v", err)
	}

	if err := s.DeleteToken("live"); err != nil {
		t.Fatal(err)
	}
	if tok, _ := s.LoadToken("live"); tok != nil {
		t.Error("token still present after delete")
	}
	if err := s.DeleteToken("live"); err != nil {
		t.Errorf("deleting a missing token: %v", err)
	}
}

func TestKeychainTokensAreScopedToStoreDir(t *testing.T) {
	a := newKeychainStore(t)
	b := &Store{Dir: t.TempDir(), Tokens: &KeychainTokens{Service: KeychainService, Prefix: "other"}}
	if err := a.SaveToken("prod", NewToken("hvs.a", 0, time.Now())); err != nil {
		t.Fatal(err)
	}
	if tok, err := b.LoadToken("prod"); tok != nil || err != nil {
		t.Errorf("other store sees token: %v, %v", tok, err)
	}
}

func TestKeychainErrorsPropagate(t *testing.T) {
	s := newKeychainStore(t)
	keyring.MockInitWithError(errors.New("no secret service"))
	t.Cleanup(keyring.MockInit)
	if _, err := s.LoadToken("prod"); err == nil {
		t.Error("LoadToken: expected error")
	}
	if err := s.SaveToken("prod", NewToken("hvs.x", 0, time.Now())); err == nil {
		t.Error("SaveToken: expected error")
	}
}

func TestDefaultTokenStoreIsFile(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	if err := s.SaveToken("prod", NewToken("hvs.x", 0, time.Now())); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Tokens.(*FileTokens); !ok {
		t.Errorf("token store = %T, want *FileTokens", s.Tokens)
	}
	if _, err := os.Stat(filepath.Join(s.Dir, "tokens", "prod.json")); err != nil {
		t.Error(err)
	}
}

func TestUnknownTokenStoreRejected(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	os.WriteFile(s.ConfigPath(), []byte("token_store: vault\n"), 0o600)
	if _, err := s.LoadToken("prod"); err == nil {
		t.Error("expected error for unknown token_store")
	}
	if _, err := s.LoadConfig(); err == nil {
		t.Error("LoadConfig: expected error for unknown token_store")
	}
}
