// Package rpc implements a lightweight typed RPC dispatcher [PROTOCOL-008]
// with request IDs, timeouts, cancellation, authorization hooks, and
// structured errors using only the Go standard library.
package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Request is a versioned RPC call envelope.
type Request struct {
	ID      string          `json:"id"`
	Version string          `json:"version"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is a structured RPC reply.
type Response struct {
	ID     string          `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
}

// Error is a machine-readable RPC error.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Handler executes a single RPC method.
type Handler func(ctx context.Context, params json.RawMessage) (any, error)

// Authorizer gates method calls; return non-nil error to deny.
type Authorizer func(ctx context.Context, method string) error

// Registry maps versioned RPC method names to handlers.
type Registry struct {
	mu       sync.RWMutex
	handlers map[string]Handler
	authz    Authorizer
	timeout  time.Duration
}

// NewRegistry creates an RPC Registry with an optional authorizer and default timeout.
func NewRegistry(authz Authorizer, defaultTimeout time.Duration) *Registry {
	if defaultTimeout <= 0 {
		defaultTimeout = 15 * time.Second
	}
	return &Registry{
		handlers: make(map[string]Handler),
		authz:    authz,
		timeout:  defaultTimeout,
	}
}

// Register binds method to h.
func (r *Registry) Register(method string, h Handler) {
	r.mu.Lock()
	r.handlers[method] = h
	r.mu.Unlock()
}

// Dispatch validates, authorizes, executes req within timeout, and returns a
// structured Response.
func (r *Registry) Dispatch(ctx context.Context, req Request) Response {
	if req.Method == "" {
		return Response{ID: req.ID, OK: false, Error: &Error{Code: "invalid_request", Message: "method is required"}}
	}
	if r.authz != nil {
		if err := r.authz(ctx, req.Method); err != nil {
			return Response{ID: req.ID, OK: false, Error: &Error{Code: "unauthorized", Message: err.Error()}}
		}
	}
	r.mu.RLock()
	h, ok := r.handlers[req.Method]
	r.mu.RUnlock()
	if !ok {
		return Response{ID: req.ID, OK: false, Error: &Error{Code: "not_found", Message: fmt.Sprintf("unknown method %q", req.Method)}}
	}

	cctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	res, err := h(cctx, req.Params)
	if err != nil {
		code := "internal_error"
		if errors.Is(err, context.DeadlineExceeded) {
			code = "timeout"
		} else if errors.Is(err, context.Canceled) {
			code = "cancelled"
		}
		return Response{ID: req.ID, OK: false, Error: &Error{Code: code, Message: err.Error()}}
	}
	if res == nil {
		return Response{ID: req.ID, OK: true}
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return Response{ID: req.ID, OK: false, Error: &Error{Code: "encode_error", Message: err.Error()}}
	}
	return Response{ID: req.ID, OK: true, Result: raw}
}
