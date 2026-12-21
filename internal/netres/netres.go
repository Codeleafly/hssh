// Package netres implements HSSH's network resilience primitives: exponential
// backoff with crypto/rand jitter [NETWORK-003], RTT/jitter quality scoring
// [NETWORK-006], local IP/interface transition detection [NETWORK-002], and a
// safe-only offline operation queue [NETWORK-010].
package netres

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// BackoffPolicy computes randomized exponential retry delays.
type BackoffPolicy struct {
	Base       time.Duration
	Max        time.Duration
	MaxRetries int
	Jitter     float64 // 0.0 .. 1.0
}

// DefaultBackoff returns conservative reconnection settings.
func DefaultBackoff() BackoffPolicy {
	return BackoffPolicy{
		Base:       250 * time.Millisecond,
		Max:        15 * time.Second,
		MaxRetries: 8,
		Jitter:     0.25,
	}
}

// Delay returns the retry delay for attempt (0-indexed) and whether retries
// remain under MaxRetries.
func (p BackoffPolicy) Delay(attempt int) (time.Duration, bool) {
	if p.MaxRetries > 0 && attempt >= p.MaxRetries {
		return 0, false
	}
	if attempt < 0 {
		attempt = 0
	}
	base := p.Base
	if base <= 0 {
		base = 250 * time.Millisecond
	}
	maxD := p.Max
	if maxD < base {
		maxD = base
	}
	mult := math.Pow(2, float64(attempt))
	d := time.Duration(float64(base) * mult)
	if d > maxD || d <= 0 {
		d = maxD
	}
	if p.Jitter > 0 {
		var b [8]byte
		_, _ = rand.Read(b[:])
		frac := float64(binary.BigEndian.Uint64(b[:])) / float64(math.MaxUint64)
		span := float64(d) * p.Jitter
		d = time.Duration(float64(d) - span + 2*span*frac)
		if d < 0 {
			d = 0
		}
	}
	return d, true
}

// QualityMonitor tracks RTT samples, jitter, loss rate, and computes a 0..100
// connection quality score.
type QualityMonitor struct {
	mu       sync.Mutex
	rtts     []time.Duration
	max      int
	sent     int64
	lost     int64
}

// NewQualityMonitor creates a monitor keeping the last window RTT samples.
func NewQualityMonitor(window int) *QualityMonitor {
	if window <= 0 {
		window = 20
	}
	return &QualityMonitor{max: window}
}

// RecordRTT records a successful probe round-trip time.
func (q *QualityMonitor) RecordRTT(d time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.sent++
	if len(q.rtts) >= q.max {
		copy(q.rtts, q.rtts[1:])
		q.rtts[len(q.rtts)-1] = d
	} else {
		q.rtts = append(q.rtts, d)
	}
}

// RecordLoss records a timed-out or dropped probe.
func (q *QualityMonitor) RecordLoss() {
	q.mu.Lock()
	q.sent++
	q.lost++
	q.mu.Unlock()
}

// Snapshot describes current network health.
type Snapshot struct {
	AvgRTT   time.Duration
	Jitter   time.Duration
	LossRate float64
	Score    int // 0..100
}

// Snapshot calculates avg RTT, mean absolute jitter, loss rate, and score.
func (q *QualityMonitor) Snapshot() Snapshot {
	q.mu.Lock()
	defer q.mu.Unlock()
	var s Snapshot
	if q.sent > 0 {
		s.LossRate = float64(q.lost) / float64(q.sent)
	}
	if len(q.rtts) > 0 {
		var sum time.Duration
		for _, r := range q.rtts {
			sum += r
		}
		s.AvgRTT = sum / time.Duration(len(q.rtts))
		var jsum time.Duration
		for _, r := range q.rtts {
			diff := r - s.AvgRTT
			if diff < 0 {
				diff = -diff
			}
			jsum += diff
		}
		s.Jitter = jsum / time.Duration(len(q.rtts))
	}
	score := 100.0
	score -= s.LossRate * 70.0
	score -= math.Min(20.0, float64(s.AvgRTT.Milliseconds())/25.0)
	score -= math.Min(10.0, float64(s.Jitter.Milliseconds())/10.0)
	if score < 0 {
		score = 0
	}
	s.Score = int(math.Round(score))
	return s
}

// NetworkFingerprint captures active non-loopback interface/IP pairs so
// Wi-Fi <-> cellular transitions are detected immediately.
func NetworkFingerprint() (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	var parts []string
	for _, inf := range ifaces {
		if inf.Flags&net.FlagUp == 0 || inf.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := inf.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			parts = append(parts, inf.Name+"="+a.String())
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ";"), nil
}

// SafeOp is a queued offline operation explicitly marked safe to replay.
type SafeOp struct {
	ID      string
	Kind    string
	Payload []byte
	Safe    bool
}

var ErrUnsafeQueueOp = errors.New("netres: refusing to queue unsafe command for automatic replay")

// SafeQueue holds bounded, explicitly approved idempotent operations for
// replay after reconnection.
type SafeQueue struct {
	mu    sync.Mutex
	max   int
	items []SafeOp
}

// NewSafeQueue constructs a bounded queue.
func NewSafeQueue(max int) *SafeQueue {
	if max <= 0 {
		max = 64
	}
	return &SafeQueue{max: max}
}

// Enqueue adds op only when op.Safe is true.
func (q *SafeQueue) Enqueue(op SafeOp) error {
	if !op.Safe {
		return ErrUnsafeQueueOp
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) >= q.max {
		q.items = q.items[1:]
	}
	q.items = append(q.items, op)
	return nil
}

// Drain removes and returns all queued operations.
func (q *SafeQueue) Drain() []SafeOp {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := q.items
	q.items = nil
	return out
}
