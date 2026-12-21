package sshagent

import (
	"errors"
	"testing"
	"time"

	"github.com/hssh/hssh/internal/hostkey"
)

func TestAgentLoadSignTTLAndMaxUses(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ag := NewWithClock(func() time.Time { return now })

	kp, err := hostkey.Generate("test@hssh")
	if err != nil {
		t.Fatal(err)
	}
	fp, err := ag.Load(kp, KeyPolicy{TTL: time.Minute, MaxUses: 2})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	list := ag.List()
	if len(list) != 1 || list[0].Fingerprint != fp || list[0].Comment != "test@hssh" {
		t.Fatalf("List = %+v", list)
	}

	nonce := []byte("challenge-nonce-1234567890")
	sig, err := ag.Sign(fp, nonce)
	if err != nil {
		t.Fatalf("Sign #1: %v", err)
	}
	if !hostkey.Verify(kp.Public, nonce, sig) {
		t.Fatal("signature did not verify")
	}

	if _, err := ag.Sign(fp, nonce); err != nil {
		t.Fatalf("Sign #2: %v", err)
	}
	// After hitting MaxUses=2, the key must be removed and zeroed.
	if _, err := ag.Sign(fp, nonce); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after max uses, got %v", err)
	}

	// TTL expiration.
	fp2, err := ag.Load(kp, KeyPolicy{TTL: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(31 * time.Second)
	if _, err := ag.Sign(fp2, nonce); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
	if len(ag.List()) != 0 {
		t.Fatal("expired key should be pruned")
	}
}

func TestAgentUnloadAndClear(t *testing.T) {
	ag := New()
	kp1, _ := hostkey.Generate("one")
	kp2, _ := hostkey.Generate("two")
	fp1, _ := ag.Load(kp1, KeyPolicy{})
	_, _ = ag.Load(kp2, KeyPolicy{})

	if err := ag.Unload(fp1); err != nil {
		t.Fatalf("Unload: %v", err)
	}
	if err := ag.Unload(fp1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if len(ag.List()) != 1 {
		t.Fatalf("expected 1 key remaining, got %d", len(ag.List()))
	}
	ag.Clear()
	if len(ag.List()) != 0 {
		t.Fatalf("expected empty vault after Clear")
	}
}
