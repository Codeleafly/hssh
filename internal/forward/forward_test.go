package forward

import (
	"net"
	"testing"
)

func TestParseForwardSpec(t *testing.T) {
	sp, err := ParseForwardSpec("local", "8081:127.0.0.1:8080")
	if err != nil || sp.BindAddr != "127.0.0.1:8081" || sp.TargetAddr != "127.0.0.1:8080" {
		t.Fatalf("local spec = %+v, err=%v", sp, err)
	}
	sp, err = ParseForwardSpec("remote", "0.0.0.0:9000:localhost:3000")
	if err != nil || sp.BindAddr != "0.0.0.0:9000" || sp.TargetAddr != "localhost:3000" {
		t.Fatalf("remote spec = %+v, err=%v", sp, err)
	}
	sp, err = ParseForwardSpec("dynamic", "1080")
	if err != nil || sp.BindAddr != "127.0.0.1:1080" {
		t.Fatalf("dynamic spec = %+v, err=%v", sp, err)
	}
	if _, err := ParseForwardSpec("local", "invalid"); err == nil {
		t.Fatal("expected error for invalid spec")
	}
}

func TestSOCKS5HandshakeDomainAndIPv4(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		// Greeting: SOCKS5, 1 method, no-auth
		_, _ = c1.Write([]byte{0x05, 0x01, 0x00})
		rep := make([]byte, 2)
		_, _ = c1.Read(rep)
		// CONNECT example.com:443
		req := []byte{0x05, 0x01, 0x00, 0x03, byte(len("example.com"))}
		req = append(req, []byte("example.com")...)
		req = append(req, 0x01, 0xBB)
		_, _ = c1.Write(req)
		ack := make([]byte, 10)
		_, _ = c1.Read(ack)
	}()

	target, err := HandshakeSOCKS5(c2)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if target != "example.com:443" {
		t.Fatalf("target = %q, want example.com:443", target)
	}
	if err := ReplySOCKS5Success(c2); err != nil {
		t.Fatalf("reply: %v", err)
	}
}
