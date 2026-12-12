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
	// IssuedAt is when the token (or its TTL) was obtained. It is used to
	// scale the expiry margin for short TTLs and is zero in token files
	// written by older versions.
	IssuedAt time.Time `json:"issued_at,omitzero"`
	// Renewable reports whether Vault allows renewing the token with
	// auth/token/renew-self. False in token files written by older versions.
	Renewable bool `json:"renewable,omitempty"`
}

// MaxExpiryMargin is the longest safety margin before expiry at which a
// cached token is already treated as expired, so it is not handed to a
// command that would fail part-way through.
const MaxExpiryMargin = time.Minute

// Margin returns how long before ExpiresAt the token counts as expired:
// the smaller of MaxExpiryMargin and 10% of its original TTL. Tokens without
// a known issue time get MaxExpiryMargin.
func (t *Token) Margin() time.Duration {
	if t.ExpiresAt.IsZero() {
		return 0
	}
	if t.IssuedAt.IsZero() {
		return MaxExpiryMargin
	}
	ttl := t.ExpiresAt.Sub(t.IssuedAt)
	if ttl <= 0 {
		return 0
	}
	return min(MaxExpiryMargin, ttl/10)
}

// Expired reports whether the token has expired, or is within its safety
// margin of expiring, at now.
func (t *Token) Expired(now time.Time) bool {
	if t.ExpiresAt.IsZero() {
		return false
	}
	return !now.Before(t.ExpiresAt.Add(-t.Margin()))
}

// PastExpiry reports whether the token has actually expired at now,
// ignoring the safety margin.
func (t *Token) PastExpiry(now time.Time) bool {
	return !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt)
}

// NewToken builds a Token from an id and a TTL (0 means no expiry).
func NewToken(id string, ttl time.Duration, now time.Time) *Token {
	t := &Token{Token: id}
	if ttl > 0 {
		t.IssuedAt = now.UTC()
		t.ExpiresAt = now.Add(ttl).UTC()
	}
	return t
}

func (s *Store) tokenPath(name string) string {
	return filepath.Join(s.Dir, "tokens", name+".json")
}

// LoadToken returns the cached token for a context, or nil if none.
func (s *Store) LoadToken(name string) (*Token, error) {
	data, err := os.ReadFile(s.tokenPath(name))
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

// SaveToken caches a token for a context with owner-only permissions.
func (s *Store) SaveToken(name string, t *Token) error {
	data, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.tokenPath(name), data)
}

// DeleteToken removes a context's cached token, if any.
func (s *Store) DeleteToken(name string) error {
	err := os.Remove(s.tokenPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// RenameToken moves a cached token to a new context name, if one exists.
func (s *Store) RenameToken(from, to string) error {
	err := os.Rename(s.tokenPath(from), s.tokenPath(to))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
