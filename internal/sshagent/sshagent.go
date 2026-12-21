// Package sshagent implements a pure-Go in-memory Ed25519 key vault with TTL
// expiration, max-uses policy, and fingerprint-only listing. Private keys are
// never returned, logged, or serialized by the vault.
package sshagent

import (
	"crypto/ed25519"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/hssh/hssh/internal/hostkey"
)

var (
	ErrNotFound  = errors.New("sshagent: key not found")
	ErrExpired   = errors.New("sshagent: key expired")
	ErrExhausted = errors.New("sshagent: key max uses reached")
	ErrInvalid   = errors.New("sshagent: invalid keypair")
)

// KeyPolicy governs how long and how many times a loaded key may sign.
type KeyPolicy struct {
	// TTL expires the key after this duration (0 = no expiration).
	TTL time.Duration
	// MaxUses limits total signatures (0 = unlimited).
	MaxUses int
}

// KeyInfo is the safe, public metadata returned by List.
type KeyInfo struct {
	Fingerprint string    `json:"fingerprint"`
	PublicKey   string    `json:"public_key"`
	Comment     string    `json:"comment,omitempty"`
	AddedAt     time.Time `json:"added_at"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	Uses        int       `json:"uses"`
	MaxUses     int       `json:"max_uses,omitempty"`
}

type entry struct {
	pub       ed25519.PublicKey
	priv      ed25519.PrivateKey
	comment   string
	fp        string
	addedAt   time.Time
	expiresAt time.Time
	uses      int
	maxUses   int
}

func (e *entry) wipe() {
	for i := range e.priv {
		e.priv[i] = 0
	}
	e.priv = nil
}

// Agent is a thread-safe in-memory Ed25519 key vault.
type Agent struct {
	mu      sync.Mutex
	entries map[string]*entry
	nowFn   func() time.Time
}

// New creates an empty Agent.
func New() *Agent {
	return &Agent{
		entries: make(map[string]*entry),
		nowFn:   time.Now,
	}
}

// NewWithClock creates an Agent with a custom clock for testing.
func NewWithClock(now func() time.Time) *Agent {
	if now == nil {
		now = time.Now
	}
	return &Agent{
		entries: make(map[string]*entry),
		nowFn:   now,
	}
}

// Load adds or replaces an Ed25519 keypair in the vault under policy and
// returns its SHA-256 fingerprint.
func (a *Agent) Load(kp *hostkey.KeyPair, policy KeyPolicy) (string, error) {
	if kp == nil || len(kp.Public) != ed25519.PublicKeySize || len(kp.Private) != ed25519.PrivateKeySize {
		return "", ErrInvalid
	}
	now := a.nowFn()
	fp := hostkey.Fingerprint(kp.Public)
	pubCopy := append(ed25519.PublicKey(nil), kp.Public...)
	privCopy := append(ed25519.PrivateKey(nil), kp.Private...)

	var exp time.Time
	if policy.TTL > 0 {
		exp = now.Add(policy.TTL)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if old, ok := a.entries[fp]; ok {
		old.wipe()
	}
	a.entries[fp] = &entry{
		pub:       pubCopy,
		priv:      privCopy,
		comment:   kp.Comment,
		fp:        fp,
		addedAt:   now,
		expiresAt: exp,
		maxUses:   policy.MaxUses,
	}
	return fp, nil
}

// Unload removes a key by fingerprint and zeroes its private material in memory.
func (a *Agent) Unload(fingerprint string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.entries[fingerprint]
	if !ok {
		return ErrNotFound
	}
	e.wipe()
	delete(a.entries, fingerprint)
	return nil
}

// Clear removes and zeroes every key from the vault.
func (a *Agent) Clear() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for fp, e := range a.entries {
		e.wipe()
		delete(a.entries, fp)
	}
}

// List returns public metadata for all currently valid (unexpired) keys.
func (a *Agent) List() []KeyInfo {
	now := a.nowFn()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked(now)

	out := make([]KeyInfo, 0, len(a.entries))
	for _, e := range a.entries {
		out = append(out, KeyInfo{
			Fingerprint: e.fp,
			PublicKey:   hostkey.FormatPublicKey(e.pub, e.comment),
			Comment:     e.comment,
			AddedAt:     e.addedAt,
			ExpiresAt:   e.expiresAt,
			Uses:        e.uses,
			MaxUses:     e.maxUses,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Fingerprint < out[j].Fingerprint
	})
	return out
}

// Sign signs challenge with the key identified by fingerprint, enforcing TTL
// and max-uses policies. Expired or exhausted keys are pruned and zeroed.
func (a *Agent) Sign(fingerprint string, challenge []byte) ([]byte, error) {
	now := a.nowFn()
	a.mu.Lock()
	defer a.mu.Unlock()

	e, ok := a.entries[fingerprint]
	if !ok {
		return nil, ErrNotFound
	}
	if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
		e.wipe()
		delete(a.entries, fingerprint)
		return nil, ErrExpired
	}
	if e.maxUses > 0 && e.uses >= e.maxUses {
		e.wipe()
		delete(a.entries, fingerprint)
		return nil, ErrExhausted
	}
	sig := hostkey.Sign(e.priv, challenge)
	e.uses++
	if e.maxUses > 0 && e.uses >= e.maxUses {
		e.wipe()
		delete(a.entries, fingerprint)
	}
	return sig, nil
}

func (a *Agent) pruneLocked(now time.Time) {
	for fp, e := range a.entries {
		if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
			e.wipe()
			delete(a.entries, fp)
		}
	}
}
