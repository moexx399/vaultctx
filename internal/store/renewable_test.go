package store

import (
	"encoding/json"
	"testing"
	"time"
)

func TestRenewableRoundTripAndLegacy(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	tok := NewToken("hvs.x", time.Hour, time.Now())
	tok.Renewable = true
	if err := s.SaveToken("prod", tok); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadToken("prod")
	if err != nil || !got.Renewable {
		t.Fatalf("LoadToken = %+v, %v; want renewable", got, err)
	}
	var legacy Token
	if err := json.Unmarshal([]byte(`{"token":"hvs.old","expires_at":"2026-01-01T01:00:00Z"}`), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.Renewable {
		t.Error("legacy token should not be renewable")
	}
}

func TestPastExpiryIgnoresMargin(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tok := NewToken("hvs.x", time.Hour, now)
	inMargin := now.Add(59*time.Minute + 30*time.Second)
	if !tok.Expired(inMargin) || tok.PastExpiry(inMargin) {
		t.Error("token inside margin should be Expired but not PastExpiry")
	}
	if !tok.PastExpiry(now.Add(time.Hour)) {
		t.Error("token at expiry should be PastExpiry")
	}
	if NewToken("root", 0, now).PastExpiry(now.Add(1000 * time.Hour)) {
		t.Error("non-expiring token should never be PastExpiry")
	}
}
