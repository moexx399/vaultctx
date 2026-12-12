package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Token is a cached Vault token for one context.
type Token struct {
	Token string `json:"token"`
	// ExpiresAt is zero for tokens that never expire.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// Expired reports whether the token has expired at now.
func (t *Token) Expired(now time.Time) bool {
	return !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt)
}

// NewToken builds a Token from an id and a TTL (0 means no expiry).
func NewToken(id string, ttl time.Duration, now time.Time) *Token {
	t := &Token{Token: id}
	if ttl > 0 {
		t.ExpiresAt = now.Add(ttl).UTC()
	}
	return t
}

// TokenStore persists cached tokens by context name. Load returns nil, nil
// when no token is cached, and Delete and Rename are no-ops in that case.
type TokenStore interface {
	Load(name string) (*Token, error)
	Save(name string, t *Token) error
	Delete(name string) error
	Rename(from, to string) error
}

// Token store backends selectable with token_store in config.yaml.
const (
	TokenStoreFile     = "file"
	TokenStoreKeychain = "keychain"
)

// tokenStore returns the configured token backend, loading config.yaml the
// first time it is needed.
func (s *Store) tokenStore() (TokenStore, error) {
	if s.Tokens != nil {
		return s.Tokens, nil
	}
	cfg, err := s.LoadConfig()
	if err != nil {
		return nil, err
	}
	// LoadConfig has already rejected unknown token_store values.
	if cfg.TokenStore == TokenStoreKeychain {
		s.Tokens = &KeychainTokens{Service: KeychainService, Prefix: s.Dir}
	} else {
		s.Tokens = &FileTokens{Dir: filepath.Join(s.Dir, "tokens")}
	}
	return s.Tokens, nil
}

// LoadToken returns the cached token for a context, or nil if none.
func (s *Store) LoadToken(name string) (*Token, error) {
	ts, err := s.tokenStore()
	if err != nil {
		return nil, err
	}
	return ts.Load(name)
}

// SaveToken caches a token for a context.
func (s *Store) SaveToken(name string, t *Token) error {
	ts, err := s.tokenStore()
	if err != nil {
		return err
	}
	return ts.Save(name, t)
}

// DeleteToken removes a context's cached token, if any.
func (s *Store) DeleteToken(name string) error {
	ts, err := s.tokenStore()
	if err != nil {
		return err
	}
	return ts.Delete(name)
}

// RenameToken moves a cached token to a new context name, if one exists.
func (s *Store) RenameToken(from, to string) error {
	ts, err := s.tokenStore()
	if err != nil {
		return err
	}
	return ts.Rename(from, to)
}

// FileTokens stores tokens as JSON files with owner-only permissions.
type FileTokens struct {
	Dir string
}

func (f *FileTokens) path(name string) string {
	return filepath.Join(f.Dir, name+".json")
}

// Load implements TokenStore.
func (f *FileTokens) Load(name string) (*Token, error) {
	data, err := os.ReadFile(f.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var t Token
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

// Save implements TokenStore.
func (f *FileTokens) Save(name string, t *Token) error {
	data, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return writeFileAtomic(f.path(name), data)
}

// Delete implements TokenStore.
func (f *FileTokens) Delete(name string) error {
	err := os.Remove(f.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Rename implements TokenStore.
func (f *FileTokens) Rename(from, to string) error {
	err := os.Rename(f.path(from), f.path(to))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
