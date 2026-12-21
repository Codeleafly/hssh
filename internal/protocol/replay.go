package protocol

import (
	"errors"
	"sync"
	"sync/atomic"
)

var (
	// ErrReplayDuplicate is returned when a sequence number was already seen.
	ErrReplayDuplicate = errors.New("protocol: duplicate sequence number (replay rejected)")
	// ErrReplayTooOld is returned when a sequence number falls behind the sliding window.
	ErrReplayTooOld = errors.New("protocol: sequence number outside replay window")
	// ErrReplayZero is returned for invalid sequence number 0 (sequences start at 1).
	ErrReplayZero = errors.New("protocol: sequence number must be >= 1")
)

// Sequencer generates monotonically increasing non-zero message sequence numbers.
type Sequencer struct {
	n atomic.Uint64
}

// Next returns the next sequence number (starting at 1).
func (s *Sequencer) Next() uint64 {
	return s.n.Add(1)
}

// ReplayWindow is a constant-memory 64-slot sliding-window duplicate detector
// (similar to RFC 6479 / WireGuard anti-replay) safe for concurrent use.
type ReplayWindow struct {
	mu     sync.Mutex
	maxSeq uint64
	bitmap uint64
}

// Check accepts seq if it is >= 1, not a duplicate, and within the 64-message
// sliding window behind the highest accepted sequence number.
func (w *ReplayWindow) Check(seq uint64) error {
	if seq == 0 {
		return ErrReplayZero
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	if seq > w.maxSeq {
		shift := seq - w.maxSeq
		if shift >= 64 {
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << shift) | 1
		}
		w.maxSeq = seq
		return nil
	}
	diff := w.maxSeq - seq
	if diff >= 64 {
		return ErrReplayTooOld
	}
	mask := uint64(1) << diff
	if w.bitmap&mask != 0 {
		return ErrReplayDuplicate
	}
	w.bitmap |= mask
	return nil
}

// MaxSeq returns the highest accepted sequence number.
func (w *ReplayWindow) MaxSeq() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.maxSeq
}
