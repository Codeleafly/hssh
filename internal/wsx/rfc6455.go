package wsx

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// RFC 6455 message types.
const (
	TextMessage   = 1
	BinaryMessage = 2
	CloseMessage  = 8
	PingMessage   = 9
	PongMessage   = 10
)

// RFC 6455 opcodes.
const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

// RFC 6455 close status codes.
const (
	CloseNormalClosure           = 1000
	CloseGoingAway               = 1001
	CloseProtocolError           = 1002
	CloseUnsupportedData         = 1003
	CloseNoStatusReceived        = 1005
	CloseAbnormalClosure         = 1006
	CloseInvalidFramePayloadData = 1007
	ClosePolicyViolation         = 1008
	CloseMessageTooBig           = 1009
	CloseMandatoryExtension      = 1010
	CloseInternalServerErr       = 1011
)

const (
	wsGUID               = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxControlPayloadLen = 125
)

// CloseError represents a WebSocket close frame or abnormal termination.
type CloseError struct {
	Code int
	Text string
}

func (e *CloseError) Error() string {
	if e.Text == "" {
		return fmt.Sprintf("websocket: close %d", e.Code)
	}
	return fmt.Sprintf("websocket: close %d (%s)", e.Code, e.Text)
}

// IsCloseError reports whether err is a *CloseError matching any of codes.
func IsCloseError(err error, codes ...int) bool {
	var ce *CloseError
	if !errors.As(err, &ce) {
		return false
	}
	for _, code := range codes {
		if ce.Code == code {
			return true
		}
	}
	return false
}

// FormatCloseMessage encodes a close status code and optional UTF-8 reason.
func FormatCloseMessage(closeCode int, text string) []byte {
	if closeCode == CloseNoStatusReceived {
		return []byte{}
	}
	const maxReason = maxControlPayloadLen - 2
	if len(text) > maxReason {
		text = text[:maxReason]
		for len(text) > 0 && !utf8.ValidString(text) {
			text = text[:len(text)-1]
		}
	}
	buf := make([]byte, 2+len(text))
	binary.BigEndian.PutUint16(buf[:2], uint16(closeCode))
	copy(buf[2:], text)
	return buf
}

// WSConn is a self-contained RFC 6455 WebSocket connection implemented purely
// with the Go standard library.
type WSConn struct {
	netConn     net.Conn
	br          *bufio.Reader
	isClient    bool
	subprotocol string

	wmu       sync.Mutex
	rmu       sync.Mutex
	readLimit atomic.Int64
	closeSent atomic.Bool
	closed    atomic.Bool

	handlerMu   sync.RWMutex
	pongHandler func(appData string) error
}

func newWSConn(nc net.Conn, br *bufio.Reader, isClient bool, subprotocol string) *WSConn {
	return &WSConn{
		netConn:     nc,
		br:          br,
		isClient:    isClient,
		subprotocol: subprotocol,
	}
}

// Subprotocol returns the negotiated WebSocket subprotocol, if any.
func (c *WSConn) Subprotocol() string { return c.subprotocol }

// NetConn returns the underlying network connection.
func (c *WSConn) NetConn() net.Conn { return c.netConn }

// RemoteAddr returns the remote peer network address.
func (c *WSConn) RemoteAddr() net.Addr { return c.netConn.RemoteAddr() }

// LocalAddr returns the local network address.
func (c *WSConn) LocalAddr() net.Addr { return c.netConn.LocalAddr() }

// SetReadLimit sets the maximum size in bytes for a single message.
func (c *WSConn) SetReadLimit(limit int64) { c.readLimit.Store(limit) }

// SetReadDeadline sets the read deadline on the underlying connection.
func (c *WSConn) SetReadDeadline(t time.Time) error { return c.netConn.SetReadDeadline(t) }

// SetWriteDeadline sets the write deadline on the underlying connection.
func (c *WSConn) SetWriteDeadline(t time.Time) error { return c.netConn.SetWriteDeadline(t) }

// SetPongHandler sets the callback invoked on incoming Pong frames.
func (c *WSConn) SetPongHandler(h func(appData string) error) {
	c.handlerMu.Lock()
	c.pongHandler = h
	c.handlerMu.Unlock()
}

// Close closes the underlying network connection.
func (c *WSConn) Close() error {
	c.closed.Store(true)
	return c.netConn.Close()
}

// WriteControl writes a single control frame (Close, Ping, or Pong) with a
// write deadline. Safe for concurrent use with ReadMessage and WriteMessage.
func (c *WSConn) WriteControl(messageType int, data []byte, deadline time.Time) error {
	switch messageType {
	case CloseMessage, PingMessage, PongMessage:
	default:
		return fmt.Errorf("websocket: invalid control frame type %d", messageType)
	}
	if len(data) > maxControlPayloadLen {
		return errors.New("websocket: control frame payload too big")
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if !deadline.IsZero() {
		_ = c.netConn.SetWriteDeadline(deadline)
		defer func() { _ = c.netConn.SetWriteDeadline(time.Time{}) }()
	}
	if messageType == CloseMessage {
		c.closeSent.Store(true)
	}
	return c.writeFrameLocked(true, byte(messageType), data)
}

// WriteMessage writes a complete Text, Binary, Close, Ping, or Pong message.
func (c *WSConn) WriteMessage(messageType int, data []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if messageType == CloseMessage {
		if len(data) > maxControlPayloadLen {
			return errors.New("websocket: control frame payload too big")
		}
		c.closeSent.Store(true)
	} else if (messageType == PingMessage || messageType == PongMessage) && len(data) > maxControlPayloadLen {
		return errors.New("websocket: control frame payload too big")
	}
	return c.writeFrameLocked(true, byte(messageType), data)
}

// writeFrameLocked writes one RFC 6455 frame. Caller must hold c.wmu.
func (c *WSConn) writeFrameLocked(fin bool, opcode byte, payload []byte) error {
	b0 := opcode & 0x0F
	if fin {
		b0 |= 0x80
	}

	var hdr [14]byte
	hdr[0] = b0
	n := 2

	length := len(payload)
	switch {
	case length <= 125:
		hdr[1] = byte(length)
	case length <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(length))
		n = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(length))
		n = 10
	}

	if !c.isClient {
		if _, err := c.netConn.Write(hdr[:n]); err != nil {
			return err
		}
		if length > 0 {
			_, err := c.netConn.Write(payload)
			return err
		}
		return nil
	}

	// RFC 6455 §5.3: Client-to-server frames MUST be masked.
	hdr[1] |= 0x80
	var mask [4]byte
	if _, err := io.ReadFull(rand.Reader, mask[:]); err != nil {
		return err
	}
	copy(hdr[n:n+4], mask[:])
	n += 4

	frame := make([]byte, n+length)
	copy(frame[:n], hdr[:n])
	maskBytes(mask, payload, frame[n:])
	_, err := c.netConn.Write(frame)
	return err
}

func maskBytes(mask [4]byte, src, dst []byte) {
	for i, b := range src {
		dst[i] = b ^ mask[i&3]
	}
}

func unmaskInPlace(mask [4]byte, data []byte) {
	for i, b := range data {
		data[i] = b ^ mask[i&3]
	}
}

// ReadMessage reads the next complete data message (Text or Binary), handling
// fragmentation and protocol control frames (Ping, Pong, Close) transparently.
func (c *WSConn) ReadMessage() (messageType int, p []byte, err error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	var (
		inFrag  bool
		fragTyp int
		buf     bytes.Buffer
		limit   = c.readLimit.Load()
	)

	for {
		fin, rsv, opcode, masked, mask, payloadLen, err := c.readHeader()
		if err != nil {
			return 0, nil, err
		}

		// RSV1-3 must be zero because no extensions are negotiated.
		if rsv != 0 {
			return 0, nil, c.failProtocol(CloseProtocolError, "unexpected reserved bits")
		}

		// RFC 6455 §5.1: Server MUST reject unmasked client frames; client
		// MUST reject masked server frames.
		if c.isClient && masked {
			return 0, nil, c.failProtocol(CloseProtocolError, "received masked frame from server")
		}
		if !c.isClient && !masked {
			return 0, nil, c.failProtocol(CloseProtocolError, "received unmasked frame from client")
		}

		// Control frames (opcode >= 0x8).
		if opcode >= 0x8 {
			if !fin {
				return 0, nil, c.failProtocol(CloseProtocolError, "fragmented control frame")
			}
			if payloadLen > maxControlPayloadLen {
				return 0, nil, c.failProtocol(CloseProtocolError, "control frame payload too big")
			}
			payload, err := c.readPayload(payloadLen, masked, mask)
			if err != nil {
				return 0, nil, err
			}

			switch opcode {
			case opPing:
				_ = c.WriteControl(PongMessage, payload, time.Now().Add(5*time.Second))
				continue
			case opPong:
				c.handlerMu.RLock()
				h := c.pongHandler
				c.handlerMu.RUnlock()
				if h != nil {
					if err := h(string(payload)); err != nil {
						return 0, nil, err
					}
				}
				continue
			case opClose:
				ce := parseClosePayload(payload)
				if ce.Code == CloseProtocolError {
					return 0, nil, c.failProtocol(CloseProtocolError, ce.Text)
				}
				if ce.Code == CloseInvalidFramePayloadData {
					return 0, nil, c.failProtocol(CloseInvalidFramePayloadData, ce.Text)
				}
				if !c.closeSent.Load() {
					replyCode := ce.Code
					if replyCode == CloseNoStatusReceived {
						replyCode = CloseNormalClosure
					}
					_ = c.WriteControl(CloseMessage, FormatCloseMessage(replyCode, ""), time.Now().Add(2*time.Second))
				}
				return 0, nil, ce
			default:
				return 0, nil, c.failProtocol(CloseProtocolError, "unknown control opcode")
			}
		}

		// Data frames.
		switch opcode {
		case opContinuation:
			if !inFrag {
				return 0, nil, c.failProtocol(CloseProtocolError, "unexpected continuation frame")
			}
		case opText, opBinary:
			if inFrag {
				return 0, nil, c.failProtocol(CloseProtocolError, "expected continuation frame")
			}
			fragTyp = int(opcode)
			inFrag = true
		default:
			return 0, nil, c.failProtocol(CloseProtocolError, "unknown data opcode")
		}

		// Enforce maximum message size before allocating.
		if limit > 0 {
			if payloadLen > uint64(limit) || uint64(buf.Len())+payloadLen > uint64(limit) {
				return 0, nil, c.failProtocol(CloseMessageTooBig, "message too big")
			}
		}

		payload, err := c.readPayload(payloadLen, masked, mask)
		if err != nil {
			return 0, nil, err
		}

		if fin && buf.Len() == 0 {
			if fragTyp == TextMessage && !utf8.Valid(payload) {
				return 0, nil, c.failProtocol(CloseInvalidFramePayloadData, "invalid UTF-8 in text frame")
			}
			return fragTyp, payload, nil
		}

		buf.Write(payload)
		if fin {
			out := buf.Bytes()
			if fragTyp == TextMessage && !utf8.Valid(out) {
				return 0, nil, c.failProtocol(CloseInvalidFramePayloadData, "invalid UTF-8 in text frame")
			}
			return fragTyp, out, nil
		}
	}
}

func (c *WSConn) readHeader() (fin bool, rsv, opcode byte, masked bool, mask [4]byte, payloadLen uint64, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, 0, false, mask, 0, mapReadErr(err)
	}
	fin = (hdr[0] & 0x80) != 0
	rsv = hdr[0] & 0x70
	opcode = hdr[0] & 0x0F
	masked = (hdr[1] & 0x80) != 0
	lenByte := hdr[1] & 0x7F

	switch lenByte {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, 0, false, mask, 0, mapReadErr(err)
		}
		payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, 0, false, mask, 0, mapReadErr(err)
		}
		payloadLen = binary.BigEndian.Uint64(ext[:])
		if payloadLen&(1<<63) != 0 {
			return false, 0, 0, false, mask, 0, c.failProtocol(CloseProtocolError, "invalid 64-bit payload length")
		}
	default:
		payloadLen = uint64(lenByte)
	}

	if masked {
		if _, err = io.ReadFull(c.br, mask[:]); err != nil {
			return false, 0, 0, false, mask, 0, mapReadErr(err)
		}
	}
	return fin, rsv, opcode, masked, mask, payloadLen, nil
}

func (c *WSConn) readPayload(n uint64, masked bool, mask [4]byte) ([]byte, error) {
	if n == 0 {
		return nil, nil
	}
	maxInt := uint64(^uint(0) >> 1)
	if n > maxInt {
		return nil, c.failProtocol(CloseMessageTooBig, "message too big")
	}
	buf := make([]byte, int(n))
	if _, err := io.ReadFull(c.br, buf); err != nil {
		return nil, mapReadErr(err)
	}
	if masked {
		unmaskInPlace(mask, buf)
	}
	return buf, nil
}

func (c *WSConn) failProtocol(code int, reason string) error {
	if !c.closeSent.Load() {
		_ = c.WriteControl(CloseMessage, FormatCloseMessage(code, reason), time.Now().Add(2*time.Second))
	}
	_ = c.Close()
	return &CloseError{Code: code, Text: reason}
}

func mapReadErr(err error) error {
	if IsTimeout(err) {
		return err
	}
	if errors.Is(err, net.ErrClosed) {
		return err
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return &CloseError{Code: CloseAbnormalClosure, Text: err.Error()}
	}
	return err
}

func parseClosePayload(p []byte) *CloseError {
	if len(p) == 0 {
		return &CloseError{Code: CloseNoStatusReceived}
	}
	if len(p) == 1 {
		return &CloseError{Code: CloseProtocolError, Text: "truncated close code"}
	}
	code := int(binary.BigEndian.Uint16(p[:2]))
	if !isValidCloseCode(code) {
		return &CloseError{Code: CloseProtocolError, Text: fmt.Sprintf("invalid close code %d", code)}
	}
	text := p[2:]
	if !utf8.Valid(text) {
		return &CloseError{Code: CloseInvalidFramePayloadData, Text: "invalid UTF-8 in close reason"}
	}
	return &CloseError{Code: code, Text: string(text)}
}

func isValidCloseCode(code int) bool {
	if code >= 3000 && code <= 4999 {
		return true
	}
	switch code {
	case 1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011:
		return true
	default:
		return false
	}
}

// computeAcceptKey computes the RFC 6455 Sec-WebSocket-Accept header value.
func computeAcceptKey(clientKey string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, clientKey)
	_, _ = io.WriteString(h, wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func requestSubprotocols(r *http.Request) []string {
	var out []string
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(v, ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// WSUpgrader performs the server-side RFC 6455 HTTP Upgrade handshake.
type WSUpgrader struct {
	HandshakeTimeout  time.Duration
	ReadBufferSize    int
	WriteBufferSize   int
	EnableCompression bool
	Subprotocols      []string
	CheckOrigin       func(r *http.Request) bool
}

// Upgrade validates the HTTP upgrade request, hijacks the underlying TCP
// connection, sends HTTP 101 Switching Protocols, and returns a *WSConn.
func (u *WSUpgrader) Upgrade(w http.ResponseWriter, r *http.Request, responseHeader http.Header) (*WSConn, error) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, errors.New("websocket: handshake method must be GET")
	}
	if !headerContainsToken(r.Header, "Connection", "upgrade") ||
		!headerContainsToken(r.Header, "Upgrade", "websocket") {
		http.Error(w, "not a websocket handshake", http.StatusBadRequest)
		return nil, errors.New("websocket: missing Upgrade or Connection header")
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "unsupported websocket version", http.StatusBadRequest)
		return nil, errors.New("websocket: unsupported Sec-WebSocket-Version")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("websocket: missing Sec-WebSocket-Key")
	}
	if rawKey, err := base64.StdEncoding.DecodeString(key); err != nil || len(rawKey) != 16 {
		http.Error(w, "invalid Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("websocket: invalid Sec-WebSocket-Key")
	}

	if u.CheckOrigin != nil && !u.CheckOrigin(r) {
		http.Error(w, "websocket origin not allowed", http.StatusForbidden)
		return nil, errors.New("websocket: origin not allowed")
	}

	var chosenProto string
	if len(u.Subprotocols) > 0 {
		offered := requestSubprotocols(r)
	outer:
		for _, want := range u.Subprotocols {
			for _, got := range offered {
				if want == got {
					chosenProto = want
					break outer
				}
			}
		}
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket hijack unsupported", http.StatusInternalServerError)
		return nil, errors.New("websocket: response writer does not implement http.Hijacker")
	}
	nc, brw, err := hj.Hijack()
	if err != nil {
		return nil, fmt.Errorf("websocket: hijack failed: %w", err)
	}

	timeout := u.HandshakeTimeout
	if timeout <= 0 {
		timeout = DefaultHandshakeTimeout
	}
	_ = nc.SetWriteDeadline(time.Now().Add(timeout))

	var resp strings.Builder
	resp.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	resp.WriteString("Upgrade: websocket\r\n")
	resp.WriteString("Connection: Upgrade\r\n")
	resp.WriteString("Sec-WebSocket-Accept: ")
	resp.WriteString(computeAcceptKey(key))
	resp.WriteString("\r\n")
	if chosenProto != "" {
		resp.WriteString("Sec-WebSocket-Protocol: ")
		resp.WriteString(chosenProto)
		resp.WriteString("\r\n")
	}
	for k, vals := range responseHeader {
		for _, v := range vals {
			resp.WriteString(k)
			resp.WriteString(": ")
			resp.WriteString(v)
			resp.WriteString("\r\n")
		}
	}
	resp.WriteString("\r\n")

	if _, err := io.WriteString(nc, resp.String()); err != nil {
		_ = nc.Close()
		return nil, fmt.Errorf("websocket: write handshake: %w", err)
	}
	_ = nc.SetWriteDeadline(time.Time{})

	br := brw.Reader
	if u.ReadBufferSize > 0 && br.Buffered() == 0 {
		br = bufio.NewReaderSize(nc, u.ReadBufferSize)
	}
	return newWSConn(nc, br, false, chosenProto), nil
}

// dialWS performs a client-side RFC 6455 HTTP Upgrade handshake.
func dialWS(rawURL string, header http.Header, netDial func(network, addr string) (net.Conn, error),
	tlsCfg *tls.Config, timeout time.Duration, readBufSize int, subprotocols []string) (*WSConn, *http.Response, error) {
	u, err := parseWSURL(rawURL)
	if err != nil {
		return nil, nil, err
	}
	if timeout <= 0 {
		timeout = DefaultHandshakeTimeout
	}

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = defaultPortForScheme(u.Scheme)
	}
	addr := net.JoinHostPort(host, port)

	var nc net.Conn
	if netDial != nil {
		nc, err = netDial("tcp", addr)
	} else {
		nd := &net.Dialer{Timeout: timeout}
		nc, err = nd.Dial("tcp", addr)
	}
	if err != nil {
		return nil, nil, err
	}

	deadline := time.Now().Add(timeout)
	_ = nc.SetDeadline(deadline)

	if u.Scheme == "wss" {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if tlsCfg != nil {
			cfg = tlsCfg.Clone()
			if cfg.MinVersion == 0 {
				cfg.MinVersion = tls.VersionTLS12
			}
		}
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
		tc := tls.Client(nc, cfg)
		if err := tc.Handshake(); err != nil {
			_ = nc.Close()
			return nil, nil, err
		}
		nc = tc
	}

	var keyRaw [16]byte
	if _, err := io.ReadFull(rand.Reader, keyRaw[:]); err != nil {
		_ = nc.Close()
		return nil, nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyRaw[:])

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", key)
	if len(subprotocols) > 0 {
		fmt.Fprintf(&reqBuf, "Sec-WebSocket-Protocol: %s\r\n", strings.Join(subprotocols, ", "))
	}
	for k, vals := range header {
		if strings.EqualFold(k, "Host") ||
			strings.EqualFold(k, "Upgrade") ||
			strings.EqualFold(k, "Connection") ||
			strings.EqualFold(k, "Sec-WebSocket-Key") ||
			strings.EqualFold(k, "Sec-WebSocket-Version") ||
			strings.EqualFold(k, "Sec-WebSocket-Protocol") {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
		}
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(nc, reqBuf.String()); err != nil {
		_ = nc.Close()
		return nil, nil, err
	}

	brSize := readBufSize
	if brSize < 4096 {
		brSize = 4096
	}
	br := bufio.NewReaderSize(nc, brSize)
	req, err := http.NewRequest(http.MethodGet, "http://"+u.Host+path, nil)
	if err != nil {
		_ = nc.Close()
		return nil, nil, err
	}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = nc.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		// Read a small bounded body snippet before closing so callers can
		// inspect error text if desired without hanging.
		_ = nc.Close()
		return nil, resp, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	if !headerContainsToken(resp.Header, "Upgrade", "websocket") ||
		!headerContainsToken(resp.Header, "Connection", "upgrade") {
		_ = nc.Close()
		return nil, resp, errors.New("server response missing Upgrade or Connection headers")
	}
	wantAccept := computeAcceptKey(key)
	if got := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")); got != wantAccept {
		_ = nc.Close()
		return nil, resp, errors.New("invalid Sec-WebSocket-Accept header")
	}

	chosenProto := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Protocol"))
	if chosenProto != "" && len(subprotocols) > 0 {
		ok := false
		for _, p := range subprotocols {
			if p == chosenProto {
				ok = true
				break
			}
		}
		if !ok {
			_ = nc.Close()
			return nil, resp, fmt.Errorf("server chose unexpected subprotocol %s", strconv.Quote(chosenProto))
		}
	}

	_ = nc.SetDeadline(time.Time{})
	return newWSConn(nc, br, true, chosenProto), resp, nil
}
