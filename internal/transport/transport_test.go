package transport

import (
	"bytes"
	"errors"
	"net"
	"testing"
)

func TestTCPConnRoundTripAndLimit(t *testing.T) {
	c1, c2 := net.Pipe()
	t1 := NewTCPConn(c1, 1024)
	t2 := NewTCPConn(c2, 1024)
	defer t1.Close()
	defer t2.Close()

	go func() {
		_ = t1.WriteText([]byte(`{"type":"hello"}`))
		_ = t1.WriteBinary([]byte{0x01, 0x02, 0x03})
	}()

	d, bin, err := t2.ReadMessage()
	if err != nil || bin || string(d) != `{"type":"hello"}` {
		t.Fatalf("text = %q bin=%v err=%v", d, bin, err)
	}
	d, bin, err = t2.ReadMessage()
	if err != nil || !bin || !bytes.Equal(d, []byte{0x01, 0x02, 0x03}) {
		t.Fatalf("bin = %v bin=%v err=%v", d, bin, err)
	}

	if err := t1.WriteBinary(bytes.Repeat([]byte("a"), 2048)); !errors.Is(err, ErrFrameTooBig) {
		t.Fatalf("oversize = %v, want ErrFrameTooBig", err)
	}
}
