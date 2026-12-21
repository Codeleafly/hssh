package ratelimit

import (
	"testing"
	"time"
)

func TestLimiterBurstAndRefill(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	lim := New(Config{
		RatePerMinute: 6, // 1 token per 10s
		Burst:         2,
		Now:           func() time.Time { return now },
	})

	if !lim.Allow("10.0.0.1:1234") {
		t.Fatal("first request should be allowed")
	}
	if !lim.Allow("10.0.0.1:5678") {
		t.Fatal("second request (same IP, different port) should be allowed")
	}
	if lim.Allow("10.0.0.1:9999") {
		t.Fatal("third request should be rate limited")
	}
	// Different IP gets its own bucket.
	if !lim.Allow("10.0.0.2:1234") {
		t.Fatal("different IP should be allowed")
	}

	// Advance 10s: 1 token refills.
	now = now.Add(10 * time.Second)
	if !lim.Allow("10.0.0.1:1111") {
		t.Fatal("expected 1 refilled token after 10s")
	}
	if lim.Allow("10.0.0.1:1111") {
		t.Fatal("bucket should be empty again")
	}
}

func TestLimiterPenalizeAndEvict(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	lim := New(Config{
		RatePerMinute: 60,
		Burst:         3,
		MaxKeys:       2,
		EntryTTL:      time.Minute,
		Now:           func() time.Time { return now },
	})

	lim.Penalize("192.0.2.1:4000", 5)
	if lim.Allow("192.0.2.1:4000") {
		t.Fatal("penalized IP should be blocked")
	}
	if !lim.Allow("192.0.2.2:4000") {
		t.Fatal("second IP should fit in MaxKeys")
	}
	if lim.Allow("192.0.2.3:4000") {
		t.Fatal("table full should fail closed")
	}

	now = now.Add(2 * time.Minute)
	if !lim.Allow("192.0.2.3:4000") {
		t.Fatal("stale entries should be evicted after EntryTTL")
	}
}

func TestLimiterDisabled(t *testing.T) {
	lim := New(Config{RatePerMinute: 0})
	if lim.Enabled() {
		t.Fatal("expected disabled limiter")
	}
	for i := 0; i < 100; i++ {
		if !lim.Allow("127.0.0.1:1") {
			t.Fatal("disabled limiter must allow all requests")
		}
	}
}
