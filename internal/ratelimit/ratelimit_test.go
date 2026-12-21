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
	// Third IP triggers bounded LRU eviction of the unpenalized entry while
	// keeping the map strictly bounded at MaxKeys and preserving the penalty.
	if !lim.Allow("192.0.2.3:4000") {
		t.Fatal("third IP should be admitted via LRU eviction")
	}
	if lim.Len() != 2 {
		t.Fatalf("Len = %d, want 2", lim.Len())
	}
	if lim.Allow("192.0.2.1:4000") {
		t.Fatal("recently penalized IP should remain blocked after LRU eviction of unpenalized peer")
	}

	now = now.Add(2 * time.Minute)
	if !lim.Allow("192.0.2.4:4000") {
		t.Fatal("stale entries should be evicted after EntryTTL")
	}
}

func TestLimiterPenalizeUpdatesLastSeen(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	lim := New(Config{
		RatePerMinute: 60,
		Burst:         2,
		MaxKeys:       2,
		EntryTTL:      1 * time.Minute,
		Now:           func() time.Time { return now },
	})
	_ = lim.Allow("192.0.2.1")
	now = now.Add(30 * time.Second)
	_ = lim.Allow("192.0.2.2")
	now = now.Add(20 * time.Second)
	// Penalize .1 so its lastSeen refreshes to t+50s (newer than .2 at t+30s).
	lim.Penalize("192.0.2.1", 5)
	// At t+95s, .2 is expired (65s idle > 60s), while .1 is NOT (45s idle < 60s).
	now = now.Add(45 * time.Second)
	lim.mu.Lock()
	lim.evictExpiredLocked(now)
	_, has1 := lim.buckets["192.0.2.1"]
	_, has2 := lim.buckets["192.0.2.2"]
	lim.mu.Unlock()
	if !has1 || has2 {
		t.Fatalf("expected .1 retained and .2 evicted after Penalize refresh: has1=%v has2=%v", has1, has2)
	}
}

func TestLimiterLRUEvictionAllows4097thIP(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	lim := New(Config{
		RatePerMinute: 60,
		Burst:         2,
		MaxKeys:       4096,
		EntryTTL:      10 * time.Minute,
		Now:           func() time.Time { return now },
	})
	for i := 0; i < 4096; i++ {
		if !lim.Allow(itoaIP(i)) {
			t.Fatalf("expected IP %d to be allowed", i)
		}
	}
	if lim.Len() != 4096 {
		t.Fatalf("Len = %d, want 4096", lim.Len())
	}
	// 4097th legitimate IP must still be served and table must stay bounded.
	legit := "198.51.100.10"
	if !lim.Allow(legit) {
		t.Fatal("4097th legitimate IP must not be blocked by full table")
	}
	if !lim.Allow(legit) {
		t.Fatal("second request from 4097th legitimate IP should consume burst")
	}
	if lim.Allow(legit) {
		t.Fatal("third request from 4097th legitimate IP should be rate-limited")
	}
	if lim.Len() != 4096 {
		t.Fatalf("Len = %d, want 4096", lim.Len())
	}
}

func itoaIP(i int) string {
	a := (i >> 8) & 0xff
	b := i & 0xff
	return "10.0." + intToDec(a) + "." + intToDec(b)
}

func intToDec(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	pos := len(buf)
	for n > 0 {
		pos--
		buf[pos] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[pos:])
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
