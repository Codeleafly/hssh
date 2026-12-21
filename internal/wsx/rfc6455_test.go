package wsx

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRFC6455ComputeAcceptKey(t *testing.T) {
	// Official RFC 6455 §1.3 test vector.
	got := computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==")
	want := "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	if got != want {
		t.Fatalf("computeAcceptKey = %q, want %q", got, want)
	}
}

func TestRFC6455EchoAndPayloads(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := Upgrader(DefaultLimits(), nil)
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn := NewConn(ws, DefaultLimits())
		defer conn.Close()

		for {
			data, binary, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if binary {
				_ = conn.WriteBinary(data)
			} else {
				_ = conn.WriteText(data)
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	d := &Dialer{Timeout: 5 * time.Second, Limits: DefaultLimits()}
	conn, resp, err := d.Dial(wsURL)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
	if conn.Underlying().Subprotocol() != ProtocolSubprotocol {
		t.Fatalf("subprotocol = %q, want %q", conn.Underlying().Subprotocol(), ProtocolSubprotocol)
	}

	// Small text (7-bit length), medium binary (16-bit length), large binary.
	for _, tc := range []struct {
		name   string
		binary bool
		data   []byte
	}{
		{"small-text", false, []byte("hello websocket from scratch!")},
		{"medium-bin-16bit", true, bytes.Repeat([]byte{0xAB, 0xCD}, 1024)},
		{"large-bin-200k", true, bytes.Repeat([]byte{0x12, 0x34, 0x56, 0x78}, 50000)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.binary {
				err = conn.WriteBinary(tc.data)
			} else {
				err = conn.WriteText(tc.data)
			}
			if err != nil {
				t.Fatalf("write: %v", err)
			}
			got, isBin, err := conn.ReadMessage()
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if isBin != tc.binary {
				t.Fatalf("binary = %v, want %v", isBin, tc.binary)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("payload mismatch: len %d vs %d", len(got), len(tc.data))
			}
		})
	}
}

func TestRFC6455PingPongAndFragmentation(t *testing.T) {
	serverGot := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := Upgrader(DefaultLimits(), nil)
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn := NewConn(ws, DefaultLimits())
		defer conn.Close()
		data, _, err := conn.ReadMessage()
		if err == nil {
			serverGot <- data
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	d := &Dialer{Timeout: 5 * time.Second, Limits: DefaultLimits()}
	conn, _, err := d.Dial(wsURL)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	pongCh := make(chan struct{}, 1)
	conn.SetPongHandler(pongCh)
	if err := conn.WritePing([]byte("keepalive")); err != nil {
		t.Fatalf("ping: %v", err)
	}

	// Send fragmented binary message: "hello " + "world!" with a control frame
	// interleaved between fragments.
	raw := conn.Underlying()
	raw.wmu.Lock()
	if err := raw.writeFrameLocked(false, opBinary, []byte("hello ")); err != nil {
		raw.wmu.Unlock()
		t.Fatalf("frag 1: %v", err)
	}
	if err := raw.writeFrameLocked(true, opPing, []byte("mid")); err != nil {
		raw.wmu.Unlock()
		t.Fatalf("mid ping: %v", err)
	}
	if err := raw.writeFrameLocked(true, opContinuation, []byte("world!")); err != nil {
		raw.wmu.Unlock()
		t.Fatalf("frag 2: %v", err)
	}
	raw.wmu.Unlock()

	select {
	case got := <-serverGot:
		if string(got) != "hello world!" {
			t.Fatalf("reassembled = %q, want %q", string(got), "hello world!")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for fragmented message")
	}

	// Trigger read so incoming pongs are dispatched.
	_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	_, _, _ = conn.ReadMessage()
	select {
	case <-pongCh:
	default:
		t.Fatal("expected pong handler signal")
	}
}

func TestRFC6455RejectsOversizedMessage(t *testing.T) {
	lim := DefaultLimits()
	lim.MaxFrameBytes = 100
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := Upgrader(lim, nil)
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn := NewConn(ws, lim)
		defer conn.Close()
		_, _, _ = conn.ReadMessage()
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	d := &Dialer{Timeout: 5 * time.Second, Limits: DefaultLimits()}
	conn, _, err := d.Dial(wsURL)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteBinary(bytes.Repeat([]byte("x"), 200)); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _, err = conn.ReadMessage()
	if err == nil {
		t.Fatal("expected close error for oversized message")
	}
	if !IsCloseError(err, CloseMessageTooBig) {
		t.Fatalf("got %v, want CloseMessageTooBig (1009)", err)
	}
	if !strings.Contains(err.Error(), "1009") {
		t.Fatalf("error %q should include 1009", err.Error())
	}
}

func TestRFC6455RejectsBadOrigin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := Upgrader(DefaultLimits(), nil)
		_, _ = up.Upgrade(w, r, nil)
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	hdr := http.Header{}
	hdr.Set("Origin", "http://evil.example")
	d := &Dialer{Timeout: 5 * time.Second, Limits: DefaultLimits(), Header: hdr}
	_, resp, err := d.Dial(wsURL)
	if err == nil {
		t.Fatal("expected origin rejection")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("got resp=%v, want 403", resp)
	}
}

func TestRFC6455WSSRoundTrip(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := Upgrader(DefaultLimits(), nil)
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn := NewConn(ws, DefaultLimits())
		defer conn.Close()
		data, _, err := conn.ReadMessage()
		if err == nil {
			_ = conn.WriteText(append([]byte("tls:"), data...))
		}
	}))
	defer srv.Close()

	wsURL := "wss" + strings.TrimPrefix(srv.URL, "https")
	tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	d := &Dialer{
		Timeout:   5 * time.Second,
		Limits:    DefaultLimits(),
		TLSConfig: WrapClientTLS(tlsCfg),
	}
	conn, _, err := d.Dial(wsURL)
	if err != nil {
		t.Fatalf("wss dial failed: %v", err)
	}
	defer conn.Close()
	if !conn.IsTLS() {
		t.Fatal("expected IsTLS() == true")
	}
	if err := conn.WriteText([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, _, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "tls:ping" {
		t.Fatalf("got %q, want %q", string(got), "tls:ping")
	}
}
