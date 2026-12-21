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

func TestTranscriptBindingDetectsTampering(t *testing.T) {
	initState, pub, err := NewInitiator()
	if err != nil {
		t.Fatalf("NewInitiator: %v", err)
	}
	resp, s1, err := Encapsulate(pub)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}

	// Tampered ciphertext must yield a different secret.
	badCT := resp
	badCT.Ciphertext = append([]byte(nil), resp.Ciphertext...)
	badCT.Ciphertext[0] ^= 0xFF
	sBadCT, err := initState.Decapsulate(badCT)
	if err != nil {
		t.Fatalf("Decapsulate badCT: %v", err)
	}
	if sBadCT == s1 {
		t.Fatal("tampered ciphertext produced identical shared secret")
	}

	// Modifying any transcript field directly in combineSecrets must change output.
	x := []byte("x-secret")
	pq := []byte("pq-secret")
	ix := []byte("init-x")
	rx := []byte("resp-x")
	ek := []byte("mlkem-ek")
	ct := []byte("ct")
	base := combineSecrets(x, pq, ix, rx, ek, ct)
	if combineSecrets(x, pq, []byte("init-X"), rx, ek, ct) == base {
		t.Fatal("changing initX did not change combined secret")
	}
	if combineSecrets(x, pq, ix, []byte("resp-X"), ek, ct) == base {
		t.Fatal("changing respX did not change combined secret")
	}
	if combineSecrets(x, pq, ix, rx, []byte("mlkem-EK"), ct) == base {
		t.Fatal("changing mlkemEK did not change combined secret")
	}
	if combineSecrets(x, pq, ix, rx, ek, []byte("CT")) == base {
		t.Fatal("changing ciphertext did not change combined secret")
	}
}
