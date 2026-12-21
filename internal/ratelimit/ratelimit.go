// Package ratelimit implements a bounded, thread-safe per-IP token-bucket
// rate limiter using only the Go standard library.
package ratelimit

import (
	"container/list"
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
	key      string
	tokens   float64
	lastRef  time.Time
	lastSeen time.Time
	elem     *list.Element
}

// Limiter enforces per-key token-bucket limits with bounded LRU eviction.
type Limiter struct {
	cfg     Config
	rateSec float64
	burst   float64
	nowFn   func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
	order   *list.List // front = most recently used, back = least recently used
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
		order:   list.New(),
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
			l.evictExpiredLocked(now)
		}
		if len(l.buckets) >= l.cfg.MaxKeys {
			l.evictLRULocked()
		}
		b = &bucket{
			key:      k,
			tokens:   l.burst,
			lastRef:  now,
			lastSeen: now,
		}
		b.elem = l.order.PushFront(b)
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
		l.order.MoveToFront(b.elem)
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
			l.evictExpiredLocked(now)
		}
		if len(l.buckets) >= l.cfg.MaxKeys {
			l.evictLRULocked()
		}
		b = &bucket{
			key:      k,
			tokens:   l.burst,
			lastRef:  now,
			lastSeen: now,
		}
		b.elem = l.order.PushFront(b)
		l.buckets[k] = b
	} else {
		b.lastSeen = now
		l.order.MoveToFront(b.elem)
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

func (l *Limiter) evictExpiredLocked(now time.Time) {
	cutoff := now.Add(-l.cfg.EntryTTL)
	for el := l.order.Back(); el != nil; {
		prev := el.Prev()
		b := el.Value.(*bucket)
		if !b.lastSeen.Before(cutoff) {
			break
		}
		l.order.Remove(el)
		delete(l.buckets, b.key)
		el = prev
	}
}

// evictLRULocked drops one entry from the LRU tail so spoofed floods cannot
// permanently lock out new legitimate clients. It scans a small window from
// the tail to avoid evicting recently penalized keys when unpenalized entries
// are available.
func (l *Limiter) evictLRULocked() {
	const scanWindow = 32
	victim := l.order.Back()
	if victim == nil {
		return
	}
	el := victim
	for i := 0; i < scanWindow && el != nil; i++ {
		if el.Value.(*bucket).tokens >= 1 {
			victim = el
			break
		}
		el = el.Prev()
	}
	b := victim.Value.(*bucket)
	l.order.Remove(victim)
	delete(l.buckets, b.key)
}
