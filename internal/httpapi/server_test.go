package httpapi

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hssh/hssh/internal/config"
	"github.com/hssh/hssh/internal/wsx"
)

func newTestAPIServer(t *testing.T, cfg *config.HostConfig) *Server {
	t.Helper()
	s, err := New(Options{
		Config: cfg,
		Upgrade: func(w http.ResponseWriter, r *http.Request) (*wsx.Conn, error) {
			return nil, http.ErrNotSupported
		},
		Session: func(conn *wsx.Conn, r *http.Request) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMetricsAuthAndLoopbackGating(t *testing.T) {
	// 1. AuthNone: loopback allowed, remote rejected, /api/status stays public.
	sNone := newTestAPIServer(t, &config.HostConfig{Host: "127.0.0.1", Port: 8080, AuthMode: config.AuthNone})

	reqStatus := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	reqStatus.RemoteAddr = "203.0.113.9:1234"
	recStatus := httptest.NewRecorder()
	sNone.mux.ServeHTTP(recStatus, reqStatus)
	if recStatus.Code != http.StatusOK {
		t.Fatalf("/api/status remote = %d, want 200", recStatus.Code)
	}

	for _, path := range []string{"/metrics", "/api/metrics", "/dashboard"} {
		reqRemote := httptest.NewRequest(http.MethodGet, path, nil)
		reqRemote.RemoteAddr = "203.0.113.9:1234"
		recRemote := httptest.NewRecorder()
		sNone.mux.ServeHTTP(recRemote, reqRemote)
		if recRemote.Code != http.StatusForbidden {
			t.Fatalf("%s remote (AuthNone) = %d, want 403", path, recRemote.Code)
		}

		reqLocal := httptest.NewRequest(http.MethodGet, path, nil)
		reqLocal.RemoteAddr = "127.0.0.1:54321"
		recLocal := httptest.NewRecorder()
		sNone.mux.ServeHTTP(recLocal, reqLocal)
		if recLocal.Code != http.StatusOK {
			t.Fatalf("%s loopback (AuthNone) = %d, want 200", path, recLocal.Code)
		}
	}

	// 2. AuthNone + EnableMetrics: remote allowed.
	sPub := newTestAPIServer(t, &config.HostConfig{Host: "0.0.0.0", Port: 8080, AuthMode: config.AuthNone, EnableMetrics: true})
	reqPub := httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
	reqPub.RemoteAddr = "203.0.113.9:1234"
	recPub := httptest.NewRecorder()
	sPub.mux.ServeHTTP(recPub, reqPub)
	if recPub.Code != http.StatusOK {
		t.Fatalf("/api/metrics remote (EnableMetrics) = %d, want 200", recPub.Code)
	}

	// 3. AuthToken: requires Bearer token (and TLS or loopback).
	sTok := newTestAPIServer(t, &config.HostConfig{Host: "0.0.0.0", Port: 8080, AuthMode: config.AuthToken, Token: "secret-tok"})
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
	reqNoAuth.RemoteAddr = "127.0.0.1:1234"
	recNoAuth := httptest.NewRecorder()
	sTok.mux.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("/api/metrics without token = %d, want 401", recNoAuth.Code)
	}

	reqPlainRemote := httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
	reqPlainRemote.RemoteAddr = "203.0.113.9:1234"
	reqPlainRemote.Header.Set("Authorization", "Bearer secret-tok")
	recPlainRemote := httptest.NewRecorder()
	sTok.mux.ServeHTTP(recPlainRemote, reqPlainRemote)
	if recPlainRemote.Code != http.StatusForbidden {
		t.Fatalf("/api/metrics remote plaintext with token = %d, want 403", recPlainRemote.Code)
	}

	reqTLS := httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
	reqTLS.RemoteAddr = "203.0.113.9:1234"
	reqTLS.TLS = &tls.ConnectionState{}
	reqTLS.Header.Set("Authorization", "Bearer secret-tok")
	recTLS := httptest.NewRecorder()
	sTok.mux.ServeHTTP(recTLS, reqTLS)
	if recTLS.Code != http.StatusOK {
		t.Fatalf("/api/metrics remote TLS with valid token = %d, want 200", recTLS.Code)
	}
}
