// Package transport provides a common framed transport abstraction
// [TRANSPORT-004] plus a native length-prefixed TCP transport [TRANSPORT-001]
// using only the Go standard library.
package transport

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	// DefaultMaxFrame caps a single native TCP frame at 1 MiB.
	DefaultMaxFrame = 1 << 20

	// Frame kinds for native TCP framing.
	kindBinary byte = 0x01
	kindText   byte = 0x02
)

var (
	ErrFrameTooBig = errors.New("transport: frame exceeds maximum size")
	ErrBadFrame    = errors.New("transport: invalid frame kind")
)

// Conn is the transport-independent message connection interface.
type Conn interface {
	ReadMessage() (data []byte, binary bool, err error)
	WriteText(data []byte) error
	WriteBinary(data []byte) error
	SetReadDeadline(t time.Time) error
	ClearReadDeadline() error
	Close() error
	IsTLS() bool
	RemoteAddr() net.Addr
	Name() string
}

// TCPConn is a length-prefixed native TCP/TLS framed connection:
// [4-byte big-endian length][1-byte kind][payload...].
type TCPConn struct {
	nc       net.Conn
	maxFrame uint32
	rmu      sync.Mutex
	wmu      sync.Mutex
}

// NewTCPConn wraps an established TCP or TLS connection.
func NewTCPConn(nc net.Conn, maxFrame int) *TCPConn {
	if maxFrame <= 0 {
		maxFrame = DefaultMaxFrame
	}
	return &TCPConn{nc: nc, maxFrame: uint32(maxFrame)}
}

// DialTCP opens a native TCP (or TLS) framed transport with timeout and keepalive.
func DialTCP(addr string, tlsCfg *tls.Config, timeout time.Duration, maxFrame int) (*TCPConn, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	nd := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	nc, err := nd.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	if tlsCfg != nil {
		cfg := tlsCfg.Clone()
		if cfg.MinVersion == 0 {
			cfg.MinVersion = tls.VersionTLS12
		}
		host, _, herr := net.SplitHostPort(addr)
		if herr == nil && cfg.ServerName == "" {
			cfg.ServerName = host
		}
		tc := tls.Client(nc, cfg)
		_ = nc.SetDeadline(time.Now().Add(timeout))
		if err := tc.Handshake(); err != nil {
			_ = nc.Close()
			return nil, err
		}
		_ = nc.SetDeadline(time.Time{})
		nc = tc
	}
	return NewTCPConn(nc, maxFrame), nil
}

func (c *TCPConn) Name() string {
	if c.IsTLS() {
		return "tcp+tls"
	}
	return "tcp"
}

func (c *TCPConn) IsTLS() bool {
	_, ok := c.nc.(*tls.Conn)
	return ok
}

func (c *TCPConn) RemoteAddr() net.Addr            { return c.nc.RemoteAddr() }
func (c *TCPConn) SetReadDeadline(t time.Time) error { return c.nc.SetReadDeadline(t) }
func (c *TCPConn) ClearReadDeadline() error          { return c.nc.SetReadDeadline(time.Time{}) }
func (c *TCPConn) Close() error                      { return c.nc.Close() }

func (c *TCPConn) write(kind byte, data []byte) error {
	if uint32(len(data)+1) > c.maxFrame {
		return ErrFrameTooBig
	}
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(len(data)+1))
	hdr[4] = kind

	c.wmu.Lock()
	defer c.wmu.Unlock()
	if _, err := c.nc.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	_, err := c.nc.Write(data)
	return err
}

func (c *TCPConn) WriteBinary(data []byte) error { return c.write(kindBinary, data) }
func (c *TCPConn) WriteText(data []byte) error   { return c.write(kindText, data) }

func (c *TCPConn) ReadMessage() ([]byte, bool, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	var hdr [4]byte
	if _, err := io.ReadFull(c.nc, hdr[:]); err != nil {
		return nil, false, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return nil, false, ErrBadFrame
	}
	if n > c.maxFrame {
		return nil, false, fmt.Errorf("%w: %d > %d", ErrFrameTooBig, n, c.maxFrame)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.nc, buf); err != nil {
		return nil, false, err
	}
	switch buf[0] {
	case kindBinary:
		return buf[1:], true, nil
	case kindText:
		return buf[1:], false, nil
	default:
		return nil, false, fmt.Errorf("%w: 0x%02x", ErrBadFrame, buf[0])
	}
}
