package hostkey

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateSaveLoadAndSignVerify(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "id_ed25519")

	kp, err := Generate("test@hssh")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if err := kp.SavePair(privPath); err != nil {
		t.Fatalf("save: %v", err)
	}

	loaded, err := LoadPrivateKey(privPath)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !kp.Public.Equal(loaded.Public) {
		t.Fatal("loaded public key mismatch")
	}

	fp := Fingerprint(kp.Public)
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("unexpected fingerprint format: %q", fp)
	}

	nonce := []byte("0123456789abcdef0123456789abcdef")
	sig := Sign(loaded.Private, nonce)
	if !Verify(kp.Public, nonce, sig) {
		t.Fatal("valid signature failed verification")
	}
	if Verify(kp.Public, []byte("wrong-nonce"), sig) {
		t.Fatal("invalid nonce passed verification")
	}
}

func TestAuthorizedKeysRoundTrip(t *testing.T) {
	dir := t.TempDir()
	ak := filepath.Join(dir, "authorized_keys")
	kp1, _ := Generate("one")
	kp2, _ := Generate("two")

	if err := kp1.SavePair(filepath.Join(dir, "k1")); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadAuthorizedKeys(filepath.Join(dir, "k1.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if !IsAuthorized(kp1.Public, keys) {
		t.Fatal("expected kp1 authorized")
	}
	if IsAuthorized(kp2.Public, keys) {
		t.Fatal("expected kp2 rejected")
	}
	_ = ak
}

func TestKnownHostsPoliciesAndRevocation(t *testing.T) {
	kh := &KnownHosts{Path: filepath.Join(t.TempDir(), "known_hosts")}
	fp1 := "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaAAAAAAAAAAA"
	fp2 := "SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbBBB"

	if err := kh.Check("host1:8080", fp1, PolicyStrict); !errors.Is(err, ErrUnknownHost) {
		t.Fatalf("strict unknown = %v, want ErrUnknownHost", err)
	}
	if err := kh.Check("host1:8080", fp1, PolicyAcceptNew); err != nil {
		t.Fatalf("accept-new failed: %v", err)
	}
	if err := kh.Check("host1:8080", fp1, PolicyStrict); err != nil {
		t.Fatalf("strict known failed: %v", err)
	}
	if err := kh.Check("host1:8080", fp2, PolicyStrict); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("mismatch = %v, want ErrKeyMismatch", err)
	}
	if err := kh.Revoke("host1:8080", fp1); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}
	if err := kh.Check("host1:8080", fp1, PolicyStrict); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("revoked = %v, want ErrKeyRevoked", err)
	}
	if err := kh.Check("host1:8080", fp2, PolicyOff); err != nil {
		t.Fatalf("policy off should allow: %v", err)
	}

	removed, err := kh.Remove("host1:8080")
	if err != nil || removed != 2 {
		t.Fatalf("Remove = (%d, %v), want (2, nil)", removed, err)
	}
	if err := kh.Check("host1:8080", fp1, PolicyStrict); !errors.Is(err, ErrUnknownHost) {
		t.Fatalf("after Remove expected ErrUnknownHost, got %v", err)
	}
	if p, err := ParsePolicy("yes"); err != nil || p != PolicyStrict {
		t.Fatalf("ParsePolicy(yes) = (%q, %v)", p, err)
	}
	if p, err := ParsePolicy("accept-new"); err != nil || p != PolicyAcceptNew {
		t.Fatalf("ParsePolicy(accept-new) = (%q, %v)", p, err)
	}
	if p, err := ParsePolicy("no"); err != nil || p != PolicyOff {
		t.Fatalf("ParsePolicy(no) = (%q, %v)", p, err)
	}
	if _, err := ParsePolicy("bogus"); err == nil {
		t.Fatal("expected error for invalid policy")
	}

	kh = &KnownHosts{Path: t.TempDir() + "/known_hosts"}
	if err := kh.Trust("host\nevil", "SHA256:abc"); err == nil {
		t.Fatal("expected newline injection rejection in Trust")
	}
	if err := kh.Revoke("host", "SHA256:abc\nevil"); err == nil {
		t.Fatal("expected newline injection rejection in Revoke")
	}
}
