package pqkex

import "testing"

func TestHybridX25519MLKEM768RoundTrip(t *testing.T) {
	initState, pub, err := NewInitiator()
	if err != nil {
		t.Fatalf("NewInitiator: %v", err)
	}
	resp, s1, err := Encapsulate(pub)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	s2, err := initState.Decapsulate(resp)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	if s1 != s2 {
		t.Fatalf("shared secret mismatch: %x vs %x", s1, s2)
	}
}
