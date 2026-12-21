package protocol

import (
	"errors"
	"testing"
)

func TestReplayWindowAndSequencer(t *testing.T) {
	var seq Sequencer
	if got := seq.Next(); got != 1 {
		t.Fatalf("first seq = %d, want 1", got)
	}
	if got := seq.Next(); got != 2 {
		t.Fatalf("second seq = %d, want 2", got)
	}

	var w ReplayWindow
	if err := w.Check(0); !errors.Is(err, ErrReplayZero) {
		t.Fatalf("seq 0: got %v, want ErrReplayZero", err)
	}
	if err := w.Check(1); err != nil {
		t.Fatalf("seq 1: %v", err)
	}
	if err := w.Check(1); !errors.Is(err, ErrReplayDuplicate) {
		t.Fatalf("duplicate seq 1: got %v, want ErrReplayDuplicate", err)
	}
	// Out-of-order within window.
	if err := w.Check(5); err != nil {
		t.Fatalf("seq 5: %v", err)
	}
	if err := w.Check(3); err != nil {
		t.Fatalf("out-of-order seq 3: %v", err)
	}
	if err := w.Check(3); !errors.Is(err, ErrReplayDuplicate) {
		t.Fatalf("duplicate out-of-order seq 3: got %v, want ErrReplayDuplicate", err)
	}
	// Jump far ahead so seq 2 falls outside the 64-slot window.
	if err := w.Check(100); err != nil {
		t.Fatalf("seq 100: %v", err)
	}
	if err := w.Check(36); !errors.Is(err, ErrReplayTooOld) {
		t.Fatalf("old seq 36: got %v, want ErrReplayTooOld", err)
	}
	if err := w.Check(37); err != nil {
		t.Fatalf("boundary seq 37: %v", err)
	}
	if w.MaxSeq() != 100 {
		t.Fatalf("MaxSeq = %d, want 100", w.MaxSeq())
	}
}
