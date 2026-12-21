// Package ratelimit implements a bounded, thread-safe per-IP token-bucket
// rate limiter using only the Go standard library.
package ratelimit

import (
	"net"
	"strings"
	"sync"
	"time"
)

// Config controls the token bucket behavior.
type Config struct {
	// RatePerMinute is the sustained number of allowed events per IP per minute.
	// A value <= 0 disables rate limiting.
	RatePerMinute int
	// Burst is the maximum tokens accumulated per IP (defaults to RatePerMinute,
	// capped reasonably when RatePerMinute is small).
	Burst int
	// MaxKeys bounds tracked IP entries to prevent memory exhaustion under spoofed floods.
	MaxKeys int
	// EntryTTL controls how long idle IP buckets are retained.
	EntryTTL time.Duration
	// Now optionally overrides time.Now for deterministic tests.
	Now func() time.Time
}

type bucket struct {
	tokens   float64
	lastRef  time.Time
	lastSeen time.Time
}

// Limiter enforces per-key token-bucket limits.
type Limiter struct {
	cfg     Config
	rateSec float64
	burst   float64
	nowFn   func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
}

// New creates a Limiter. When RatePerMinute <= 0, Allow always returns true.
func New(cfg Config) *Limiter {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if cfg.MaxKeys <= 0 {
		cfg.MaxKeys = 4096
	}
	if cfg.EntryTTL <= 0 {
		cfg.EntryTTL = 10 * time.Minute
	}
	burst := cfg.Burst
	if burst <= 0 && cfg.RatePerMinute > 0 {
		burst = cfg.RatePerMinute
	}
	if burst < 1 && cfg.RatePerMinute > 0 {
		burst = 1
	}
	var rateSec float64
	if cfg.RatePerMinute > 0 {
		rateSec = float64(cfg.RatePerMinute) / 60.0
	}
	return &Limiter{
		cfg:     cfg,
		rateSec: rateSec,
		burst:   float64(burst),
		nowFn:   nowFn,
		buckets: make(map[string]*bucket),
	}
}

// Enabled reports whether rate limiting is active.
func (l *Limiter) Enabled() bool {
	return l != nil && l.rateSec > 0
}

// NormalizeKey extracts the host/IP from a host:port string so ports cannot
// be rotated to bypass per-IP limiting.
func NormalizeKey(addr string) string {
	addr = strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(addr, "[]")
}

// Allow consumes one token for key and reports whether the request is permitted.
func (l *Limiter) Allow(key string) bool {
	return l.AllowN(key, 1)
}

// AllowN consumes n tokens for key and reports whether the request is permitted.
func (l *Limiter) AllowN(key string, n int) bool {
	if !l.Enabled() || n <= 0 {
		return true
	}
	k := NormalizeKey(key)
	now := l.nowFn()

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[k]
	if !ok {
		if len(l.buckets) >= l.cfg.MaxKeys {
			l.evictLocked(now)
		}
		if len(l.buckets) >= l.cfg.MaxKeys {
			// Bounded fail-safe: reject unknown flood keys when table is full.
			return false
		}
		b = &bucket{
			tokens:   l.burst,
			lastRef:  now,
			lastSeen: now,
		}
		l.buckets[k] = b
	} else {
		elapsed := now.Sub(b.lastRef).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * l.rateSec
			if b.tokens > l.burst {
				b.tokens = l.burst
			}
			b.lastRef = now
		}
		b.lastSeen = now
	}

	cost := float64(n)
	if b.tokens < cost {
		return false
	}
	b.tokens -= cost
	return true
}

// Penalize removes n tokens from key (e.g. after a failed authentication attempt),
// clamping at zero so the key must wait for refill.
func (l *Limiter) Penalize(key string, n int) {
	if !l.Enabled() || n <= 0 {
		return
	}
	k := NormalizeKey(key)
	now := l.nowFn()

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[k]
	if !ok {
		if len(l.buckets) >= l.cfg.MaxKeys {
			l.evictLocked(now)
		}
		if len(l.buckets) >= l.cfg.MaxKeys {
			return
		}
		b = &bucket{
			tokens:   l.burst,
			lastRef:  now,
			lastSeen: now,
		}
		l.buckets[k] = b
	}
	b.tokens -= float64(n)
	if b.tokens < 0 {
		b.tokens = 0
	}
	b.lastSeen = now
}

// Len returns the number of currently tracked IP keys.
func (l *Limiter) Len() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *Limiter) evictLocked(now time.Time) {
	cutoff := now.Add(-l.cfg.EntryTTL)
	for k, b := range l.buckets {
		if b.lastSeen.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
}
