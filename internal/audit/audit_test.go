package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditHashChainAndTamperDetection(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Record(Event{Action: "auth", Actor: "alice", OK: true}); err != nil {
		t.Fatal(err)
	}
	if err := l.Record(Event{Action: "exec", Actor: "alice", Target: "ls", OK: true}); err != nil {
		t.Fatal(err)
	}
	n, err := VerifyChain(p)
	if err != nil || n != 2 {
		t.Fatalf("verify = (%d, %v), want (2, nil)", n, err)
	}

	// Tamper with one byte of the log.
	raw, _ := os.ReadFile(p)
	tampered := strings.Replace(string(raw), "alice", "mallory", 1)
	_ = os.WriteFile(p, []byte(tampered), 0o600)
	if _, err := VerifyChain(p); !errors.Is(err, ErrTampered) {
		t.Fatalf("tampered verify = %v, want ErrTampered", err)
	}
}

func TestAuditLargeRecordOver64KiB(t *testing.T) {
	p := filepath.Join(t.TempDir(), "large.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("x", 96<<10)
	if err := l.Record(Event{Action: "exec", Actor: "127.0.0.1", Target: big, OK: true}); err != nil {
		t.Fatal(err)
	}
	// Re-open must handle >64 KiB line without error or dropping hash chain.
	l2, err := Open(p)
	if err != nil {
		t.Fatalf("Open large log: %v", err)
	}
	if err := l2.Record(Event{Action: "exec", Actor: "127.0.0.1", Target: "after", OK: true}); err != nil {
		t.Fatal(err)
	}
	n, err := VerifyChain(p)
	if err != nil || n != 2 {
		t.Fatalf("VerifyChain large log = (%d, %v), want (2, nil)", n, err)
	}
}
