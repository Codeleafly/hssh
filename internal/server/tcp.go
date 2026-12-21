package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"time"

	"github.com/hssh/hssh/internal/auth"
	"github.com/hssh/hssh/internal/config"
	"github.com/hssh/hssh/internal/logging"
	"github.com/hssh/hssh/internal/protocol"
	"github.com/hssh/hssh/internal/rpc"
	"github.com/hssh/hssh/internal/transport"
)

const (
	tcpIdleTimeout      = 30 * time.Second
	tcpMaxMalformedMsgs = 5
)

// startTCPListener optionally binds a native framed TCP/TLS listener alongside
// the HTTP/WebSocket endpoint [TRANSPORT-001].
func (h *Host) startTCPListener() (string, error) {
	if h.cfg.TCPAddr == "" {
		return "", nil
	}
	ln, err := net.Listen("tcp", h.cfg.TCPAddr)
	if err != nil {
		return "", err
	}
	if h.cfg.TLSEnabled() {
		cert, err := tls.LoadX509KeyPair(h.cfg.TLSCert, h.cfg.TLSKey)
		if err != nil {
			_ = ln.Close()
			return "", err
		}
		ln = tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		})
	}
	h.tcpLn = ln
	h.log.Info("native tcp listening", logging.F("address", ln.Addr().String()), logging.F("tls", h.cfg.TLSEnabled()))
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			remote := nc.RemoteAddr().String()
			if h.limiter.Enabled() && !h.limiter.Allow(remote) {
				h.recordAudit("ratelimit", remote, "tcp_accept", false)
				_ = nc.Close()
				continue
			}
			go h.serveTCPConn(transport.NewTCPConn(nc, int(h.limits.MaxFrameBytes)))
		}
	}()
	return ln.Addr().String(), nil
}

func (h *Host) serveTCPConn(tc *transport.TCPConn) {
	defer tc.Close()
	remote := tc.RemoteAddr().String()
	authenticated := h.cfg.AuthMode == config.AuthNone
	malformed := 0

	for {
		_ = tc.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
		raw, _, err := tc.ReadMessage()
		if err != nil {
			return
		}
		frame, err := protocol.Decode(raw)
		if err != nil {
			malformed++
			if malformed >= tcpMaxMalformedMsgs {
				return
			}
			continue
		}
		malformed = 0

		switch frame.Op {
		case protocol.MessageAuth:
			var m protocol.AuthMsg
			if err := protocol.DecodeControl(frame, &m); err != nil {
				_ = h.sendTCPControl(tc, &protocol.AuthResultMsg{
					Type: "auth_result", OK: false, Error: "malformed auth message", Protocol: protocol.Version,
				})
				return
			}
			cred := auth.Credential{
				Method:   auth.SafeMethodName(m.Method),
				Password: m.Password,
				Token:    m.Token,
			}
			if err := h.verifier.Authenticate(cred, tc.IsTLS()); err != nil {
				h.limiter.Penalize(remote, 3)
				h.recordAudit("tcp_auth", remote, cred.Method, false)
				_ = h.sendTCPControl(tc, &protocol.AuthResultMsg{
					Type: "auth_result", OK: false, Error: auth.ErrFailed.Error(), Protocol: protocol.Version,
				})
				return
			}
			authenticated = true
			h.recordAudit("tcp_auth", remote, cred.Method, true)
			_ = h.sendTCPControl(tc, &protocol.AuthResultMsg{
				Type: "auth_result", OK: true, Protocol: protocol.Version,
			})

		case protocol.MessagePing:
			var m protocol.PingMsg
			_ = protocol.DecodeControl(frame, &m)
			_ = h.sendTCPControl(tc, &protocol.PongMsg{Type: "pong", Seq: m.Seq, TS: nowMillis()})

		case protocol.MessageRPCRequest:
			var m protocol.RPCRequestMsg
			if protocol.DecodeControl(frame, &m) != nil {
				continue
			}
			if !authenticated {
				h.limiter.Penalize(remote, 1)
				h.recordAudit("tcp_rpc", remote, m.Method, false)
				_ = h.sendTCPControl(tc, &protocol.RPCResponseMsg{
					Type:      "rpc_response",
					ID:        m.ID,
					OK:        false,
					ErrorCode: "unauthorized",
					ErrorMsg:  "authentication required",
				})
				continue
			}
			req := rpc.Request{ID: m.ID, Version: m.Version, Method: m.Method}
			if m.Params != "" {
				req.Params = json.RawMessage(m.Params)
			}
			resp := h.rpcReg.Dispatch(withRPCActor(context.Background(), remote), req)
			h.recordAudit("tcp_rpc", remote, m.Method, resp.OK)
			out := &protocol.RPCResponseMsg{
				Type:   "rpc_response",
				ID:     resp.ID,
				OK:     resp.OK,
				Result: string(resp.Result),
			}
			if resp.Error != nil {
				out.ErrorCode = resp.Error.Code
				out.ErrorMsg = resp.Error.Message
			}
			_ = h.sendTCPControl(tc, out)

		case protocol.MessageDisconnect:
			return
		}
	}
}

func (h *Host) sendTCPControl(tc *transport.TCPConn, msg any) error {
	b, err := protocol.EncodeControl(msg)
	if err != nil {
		return err
	}
	return tc.WriteText(b)
}
