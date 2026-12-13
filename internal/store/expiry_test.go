package store

import (
	"encoding/json"
	"testing"
	"time"
)

func TestExpiredUsesSafetyMargin(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		ttl     time.Duration
		elapsed time.Duration
		want    bool
	}{
		{"long ttl, well before margin", time.Hour, 58 * time.Minute, false},
		{"long ttl, inside 1m margin", time.Hour, 59*time.Minute + 5*time.Second, true},
		{"long ttl, exactly at margin", time.Hour, 59 * time.Minute, true},
		{"long ttl, past expiry", time.Hour, 2 * time.Hour, true},
		{"short ttl, before 10% margin", 5 * time.Minute, 4*time.Minute + 29*time.Second, false},
		{"short ttl, inside 10% margin", 5 * time.Minute, 4*time.Minute + 31*time.Second, true},
		{"very short ttl, before margin", 10 * time.Second, 8 * time.Second, false},
		{"very short ttl, inside margin", 10 * time.Second, 9*time.Second + 500*time.Millisecond, true},
	}
	for _, c := range cases {
		tok := NewToken("hvs.x", c.ttl, now)
		if got := tok.Expired(now.Add(c.elapsed)); got != c.want {
			t.Errorf("%s: Expired = %v, want %v (margin %v)", c.name, got, c.want, tok.Margin())
		}
	}
}

func TestNonExpiringTokenNeverExpires(t *testing.T) {
	now := time.Now()
	tok := NewToken("root", 0, now)
	if tok.Margin() != 0 || tok.Expired(now.Add(10000*time.Hour)) {
		t.Error("zero TTL token should never expire")
	}
}

func TestLegacyTokenFileWithoutIssuedAt(t *testing.T) {
	// Token files written before issued_at existed only have token and
	// expires_at; they must still load and get the maximum margin.
	var tok Token
	if err := json.Unmarshal([]byte(`{"token":"hvs.old","expires_at":"2026-01-01T01:00:00Z"}`), &tok); err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	if tok.Token != "hvs.old" || !tok.ExpiresAt.Equal(exp) || !tok.IssuedAt.IsZero() {
		t.Fatalf("unexpected token %+v", tok)
	}
	if tok.Margin() != MaxExpiryMargin {
		t.Errorf("legacy margin = %v, want %v", tok.Margin(), MaxExpiryMargin)
	}
	if tok.Expired(exp.Add(-2 * time.Minute)) {
		t.Error("legacy token expired too early")
	}
	if !tok.Expired(exp.Add(-30 * time.Second)) {
		t.Error("legacy token within margin should be expired")
	}
	var noExp Token
	if err := json.Unmarshal([]byte(`{"token":"root"}`), &noExp); err != nil {
		t.Fatal(err)
	}
	if noExp.Expired(time.Now().Add(1000 * time.Hour)) {
		t.Error("legacy token without expiry should never expire")
	}
}

func TestIssuedAtRoundTrip(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := s.SaveToken("prod", NewToken("hvs.x", 5*time.Minute, now)); err != nil {
		t.Fatal(err)
	}
	tok, err := s.LoadToken("prod")
	if err != nil {
		t.Fatal(err)
	}
	if !tok.IssuedAt.Equal(now) || tok.Margin() != 30*time.Second {
		t.Errorf("IssuedAt = %v, margin = %v", tok.IssuedAt, tok.Margin())
	}
	if root := NewToken("root", 0, now); root.IssuedAt != (time.Time{}) {
		t.Error("non-expiring token should not record issued_at")
	}
}
