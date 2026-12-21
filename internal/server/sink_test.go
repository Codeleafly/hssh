package server

import (
	"bytes"
	"testing"

	"github.com/hssh/hssh/internal/protocol"
)

func TestWSSinkSplitPreservesOpcode(t *testing.T) {
	s := &wsSink{
		queue:    make(chan []byte, 16),
		stop:     make(chan struct{}),
		maxFrame: 10,
	}
	frame := protocol.EncodePayload(protocol.PayloadOutput, []byte("0123456789ABCDEFGH"))
	if err := s.WriteOutput(frame); err != nil {
		t.Fatalf("WriteOutput: %v", err)
	}
	var rebuilt bytes.Buffer
	chunks := 0
	for len(s.queue) > 0 {
		ch := <-s.queue
		chunks++
		if int64(len(ch)) > s.maxFrame {
			t.Fatalf("chunk %d exceeded maxFrame (%d > %d)", chunks, len(ch), s.maxFrame)
		}
		if len(ch) == 0 || protocol.OpCode(ch[0]) != protocol.PayloadOutput {
			t.Fatalf("chunk %d missing PayloadOutput opcode byte: %v", chunks, ch)
		}
		rebuilt.Write(ch[1:])
	}
	if chunks < 2 {
		t.Fatalf("expected split into >=2 chunks, got %d", chunks)
	}
	if rebuilt.String() != "0123456789ABCDEFGH" {
		t.Fatalf("rebuilt payload = %q, want %q", rebuilt.String(), "0123456789ABCDEFGH")
	}
}

func TestWSSinkRejectsTinyMaxFrame(t *testing.T) {
	frame := protocol.EncodePayload(protocol.PayloadOutput, []byte("abc"))
	for _, mf := range []int64{0, 1} {
		s := &wsSink{
			queue:    make(chan []byte, 4),
			stop:     make(chan struct{}),
			maxFrame: mf,
		}
		if err := s.WriteOutput(frame); err != protocol.ErrFrameTooBig {
			t.Fatalf("maxFrame=%d: got err=%v, want ErrFrameTooBig", mf, err)
		}
	}
	s2 := &wsSink{
		queue:    make(chan []byte, 8),
		stop:     make(chan struct{}),
		maxFrame: 2,
	}
	if err := s2.WriteOutput(frame); err != nil {
		t.Fatalf("maxFrame=2: unexpected err=%v", err)
	}
	if len(s2.queue) != 3 {
		t.Fatalf("maxFrame=2: got %d chunks, want 3", len(s2.queue))
	}
}
