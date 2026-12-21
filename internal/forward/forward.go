// Package forward implements SSH-style port forwarding spec parsing (-L, -R,
// -D), a pure-Go minimal RFC 1928 SOCKS5 CONNECT handshake, and multiplexed
// stream forwarding helpers using only the Go standard library.
package forward

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// Spec describes a single -L, -R, or -D forwarding rule.
type Spec struct {
	Kind       string // "local", "remote", "dynamic"
	BindAddr   string
	TargetAddr string
}

// ParseForwardSpec parses "bindPort:targetHost:targetPort" or
// "bindHost:bindPort:targetHost:targetPort" for -L and -R.
func ParseForwardSpec(kind, raw string) (Spec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Spec{}, errors.New("forward: empty specification")
	}
	if kind == "dynamic" {
		if _, err := strconv.Atoi(raw); err == nil {
			raw = "127.0.0.1:" + raw
		}
		if _, _, err := net.SplitHostPort(raw); err != nil {
			return Spec{}, fmt.Errorf("forward: invalid dynamic spec %q: %w", raw, err)
		}
		return Spec{Kind: "dynamic", BindAddr: raw}, nil
	}

	parts := strings.Split(raw, ":")
	switch len(parts) {
	case 3:
		bindPort, err := validatePort(parts[0])
		if err != nil {
			return Spec{}, fmt.Errorf("forward: invalid bind port in %q: %w", raw, err)
		}
		targetPort, err := validatePort(parts[2])
		if err != nil {
			return Spec{}, fmt.Errorf("forward: invalid target port in %q: %w", raw, err)
		}
		return Spec{
			Kind:       kind,
			BindAddr:   net.JoinHostPort("127.0.0.1", bindPort),
			TargetAddr: net.JoinHostPort(parts[1], targetPort),
		}, nil
	case 4:
		bindPort, err := validatePort(parts[1])
		if err != nil {
			return Spec{}, fmt.Errorf("forward: invalid bind port in %q: %w", raw, err)
		}
		targetPort, err := validatePort(parts[3])
		if err != nil {
			return Spec{}, fmt.Errorf("forward: invalid target port in %q: %w", raw, err)
		}
		bindHost := parts[0]
		if bindHost == "" {
			bindHost = "127.0.0.1"
		}
		return Spec{
			Kind:       kind,
			BindAddr:   net.JoinHostPort(bindHost, bindPort),
			TargetAddr: net.JoinHostPort(parts[2], targetPort),
		}, nil
	default:
		return Spec{}, fmt.Errorf("forward: invalid %s spec %q (want [bind_addr:]port:host:hostport)", kind, raw)
	}
}

func validatePort(s string) (string, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 || n > 65535 {
		return "", fmt.Errorf("bad port %q", s)
	}
	return strconv.Itoa(n), nil
}

// HandshakeSOCKS5 performs a minimal RFC 1928 SOCKS5 no-auth handshake on conn
// and returns the requested target "host:port". The caller must call
// ReplySOCKS5Success or ReplySOCKS5Fail after attempting to open the tunnel.
func HandshakeSOCKS5(conn net.Conn) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return "", err
	}
	if hdr[0] != 0x05 {
		return "", fmt.Errorf("socks5: unsupported version %d", hdr[0])
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", err
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return "", errors.New("socks5: client does not support no-auth")
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return "", err
	}

	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return "", err
	}
	if req[0] != 0x05 || req[1] != 0x01 { // only CONNECT supported
		_ = ReplySOCKS5Fail(conn, 0x07)
		return "", fmt.Errorf("socks5: unsupported command %d", req[1])
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case 0x03: // domain name
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return "", err
		}
		if l[0] == 0 {
			_ = ReplySOCKS5Fail(conn, 0x08)
			return "", errors.New("socks5: empty domain name")
		}
		buf := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "", err
		}
		host = string(buf)
	case 0x04: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	default:
		_ = ReplySOCKS5Fail(conn, 0x08)
		return "", fmt.Errorf("socks5: unsupported address type %d", req[3])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// ReplySOCKS5Success sends an RFC 1928 success reply.
func ReplySOCKS5Success(conn net.Conn) error {
	_, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}

// ReplySOCKS5Fail sends an RFC 1928 failure reply with the given REP byte.
func ReplySOCKS5Fail(conn net.Conn, rep byte) error {
	_, err := conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}
