// Package server implements the HSSH host: it owns the HTTP listener, the
// session manager and the per-connection protocol loop that binds a WebSocket
// to a real PTY.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hssh/hssh/internal/audit"
	"github.com/hssh/hssh/internal/auth"
	"github.com/hssh/hssh/internal/config"
	"github.com/hssh/hssh/internal/hostkey"
	"github.com/hssh/hssh/internal/httpapi"
	"github.com/hssh/hssh/internal/logging"
	"github.com/hssh/hssh/internal/protocol"
	"github.com/hssh/hssh/internal/pty"
	"github.com/hssh/hssh/internal/ratelimit"
	"github.com/hssh/hssh/internal/rbac"
	"github.com/hssh/hssh/internal/rpc"
	"github.com/hssh/hssh/internal/sessions"
	"github.com/hssh/hssh/internal/shell"
	"github.com/hssh/hssh/internal/wsx"
)

type rpcActorKey struct{}

func withRPCActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, rpcActorKey{}, actor)
}

func rpcActor(ctx context.Context) string {
	if v, ok := ctx.Value(rpcActorKey{}).(string); ok && v != "" {
		return v
	}
	return "unknown"
}

func (h *Host) recordAudit(action, actor, target string, ok bool) {
	if h.auditLog == nil {
		return
	}
	_ = h.auditLog.Record(audit.Event{
		Action: action,
		Actor:  actor,
		Target: target,
		OK:     ok,
	})
}

func (h *Host) activeRole() string {
	if h.cfg.ReadOnly {
		return rbac.RoleReadOnly
	}
	return rbac.RoleAdmin
}

func (h *Host) authorizedKeysPath() string {
	if h.cfg.AuthorizedKeys != "" {
		return h.cfg.AuthorizedKeys
	}
	return hostkey.DefaultAuthorizedKeysPath()
}

func (h *Host) newRPCRegistry() *rpc.Registry {
	reg := rpc.NewRegistry(func(_ context.Context, method string) error {
		role := h.activeRole()
		switch method {
		case "system.info", "sessions.list":
			return h.rbac.Check(role, rbac.PermSessionsList)
		case "sessions.kill":
			return h.rbac.Check(role, rbac.PermSessionsKill)
		case "audit.verify":
			return h.rbac.Check(role, rbac.PermAdmin)
		default:
			return nil
		}
	}, 15*time.Second)

	reg.Register("system.info", func(_ context.Context, _ json.RawMessage) (any, error) {
		return map[string]any{
			"name":            protocol.Name,
			"version":         protocol.VersionString,
			"protocol":        protocol.Version,
			"os":              runtime.GOOS,
			"arch":            runtime.GOARCH,
			"sessions":        h.mgr.Count(),
			"shell":           h.shellSpec.Path,
			"workdir":         h.workDir,
			"readonly":        h.cfg.ReadOnly,
			"disable_exec":    h.cfg.DisableExec,
			"disable_fileops": h.cfg.DisableFileOps,
			"disable_forward": h.cfg.DisableForward,
		}, nil
	})
	reg.Register("sessions.list", func(_ context.Context, _ json.RawMessage) (any, error) {
		return h.mgr.List(), nil
	})
	reg.Register("sessions.kill", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var p struct {
			ID string `json:"id"`
		}
		if len(raw) == 0 {
			return nil, errors.New("sessions.kill requires {\"id\":\"...\"}")
		}
		if err := json.Unmarshal(raw, &p); err != nil || strings.TrimSpace(p.ID) == "" {
			return nil, errors.New("sessions.kill requires a non-empty session id")
		}
		targetID := strings.TrimSpace(p.ID)
		// Allow unique prefix match (like `hssh sessions` short IDs).
		if _, ok := h.lookup(targetID); !ok {
			var matches []string
			for _, id := range h.liveIDs() {
				if strings.HasPrefix(id, targetID) {
					matches = append(matches, id)
				}
			}
			if len(matches) == 1 {
				targetID = matches[0]
			} else if len(matches) > 1 {
				return nil, fmt.Errorf("ambiguous session id prefix %q (%d matches)", targetID, len(matches))
			} else {
				return nil, sessions.ErrNotFound
			}
		}
		h.closeSession(targetID, "killed via rpc")
		h.recordAudit("sessions_kill", rpcActor(ctx), targetID, true)
		return map[string]any{"killed": true, "id": targetID}, nil
	})
	reg.Register("audit.verify", func(_ context.Context, _ json.RawMessage) (any, error) {
		if h.auditPath == "" {
			return map[string]any{"enabled": false}, nil
		}
		n, err := audit.VerifyChain(h.auditPath)
		if err != nil {
			return nil, err
		}
		return map[string]any{"enabled": true, "records": n, "valid": true}, nil
	})
	return reg
}

// Host is a running HSSH server.
type Host struct {
	cfg      *config.HostConfig
	log      *logging.Logger
	verifier *auth.Verifier
	mgr      *sessions.Manager
	http     *httpapi.Server
	limits   wsx.Limits
	hostKey   *hostkey.KeyPair
	auditLog  *audit.Logger
	auditPath string
	rbac      *rbac.Policy
	limiter   *ratelimit.Limiter
	rpcReg    *rpc.Registry
	tcpLn     net.Listener

	shellSpec shell.Spec
	workDir   string
	// scratchRoot holds per-session working directories when isolation is on.
	scratchRoot string
	scratchMu   sync.Mutex

	// live tracks running sessions so shutdown and resume can find them.
	liveMu sync.Mutex
	live   map[string]*liveSession

	stopOnce sync.Once
	stopped  chan struct{}
	closing  atomic.Bool
}

// Options configures a host.
type Options struct {
	Config   *config.HostConfig
	Log      *logging.Logger
	Verifier *auth.Verifier
	// DisableScratch is used by tests to keep all sessions in one directory.
	DisableScratch bool
}

// New builds a Host. It resolves the shell up front so an unusable
// configuration fails before the port is bound.
func New(o Options) (*Host, error) {
	if o.Config == nil {
		return nil, errors.New("server: config is required")
	}
	if err := o.Config.Validate(); err != nil {
		return nil, err
	}
	if !pty.Supported() {
		return nil, fmt.Errorf("server: no pseudo-terminal support on %s/%s; "+
			"HSSH will not fall back to pipes because a pipe is not a terminal",
			runtime.GOOS, runtime.GOARCH)
	}
	log := o.Log
	if log == nil {
		log = logging.Discard()
	}

	spec, err := shell.Resolve(o.Config.Shell)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}

	workDir := o.Config.WorkDir
	if workDir == "" {
		workDir = shell.HomeDir()
	}
	if st, err := os.Stat(workDir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("server: working directory %q is not usable", workDir)
	}

	verifier := o.Verifier
	if verifier == nil {
		v, err := auth.NewVerifier(o.Config)
		if err != nil {
			return nil, err
		}
		verifier = v
	}

	limits := wsx.DefaultLimits()
	if o.Config.MaxFrameSize >= 1024 {
		limits.MaxFrameBytes = int64(o.Config.MaxFrameSize)
	}
	hostKeyPath := o.Config.HostKeyFile
	if hostKeyPath == "" {
		hostKeyPath = hostkey.DefaultHostKeyPath()
	}
	hk, hkErr := hostkey.LoadOrCreate(hostKeyPath, "hssh-host")
	if hkErr != nil {
		log.Warn("host key load/create failed; using ephemeral key",
			logging.F("path", hostKeyPath),
			logging.F("reason", hkErr.Error()))
		hk, _ = hostkey.Generate("hssh-host-ephemeral")
	}

	var al *audit.Logger
	auditPath := o.Config.AuditLog
	if auditPath == "" {
		auditPath = filepath.Join(config.HSSHDir(), "audit.jsonl")
	}
	if auditPath != "" {
		l, lerr := audit.Open(auditPath)
		if lerr != nil {
			log.Warn("audit log unavailable",
				logging.F("path", auditPath),
				logging.F("reason", lerr.Error()))
			auditPath = ""
		} else {
			al = l
		}
	}

	h := &Host{
		cfg:       o.Config,
		log:       log,
		verifier:  verifier,
		mgr:       sessions.NewManager(o.Config.MaxSessions, o.Config.IdleTimeout),
		limits:    limits,
		hostKey:   hk,
		auditLog:  al,
		auditPath: auditPath,
		rbac:      rbac.DefaultPolicy(),
		limiter:   ratelimit.New(ratelimit.Config{RatePerMinute: o.Config.RateLimitPerMin}),
		shellSpec: spec,
		workDir:   workDir,
		live:      make(map[string]*liveSession),
		stopped:   make(chan struct{}),
	}
	h.rpcReg = h.newRPCRegistry()

	// The session manager's close hook is the single place that guarantees a
	// PTY is released when a session is removed for any reason.
	h.mgr.SetCloseHook(func(s *sessions.Session) {
		h.liveMu.Lock()
		l := h.live[s.ID()]
		delete(h.live, s.ID())
		h.liveMu.Unlock()
		if l != nil {
			// Closing the TerminalSession releases the PTY, hangs up the shell
			// and reaps it. This is the single place that happens.
			// Close the sink first to unblock a wedged writer, then the PTY,
			// then the socket so a blocked readLoop is released.
			if l.sink != nil {
				l.sink.Close()
			}
			l.ts.Close()
			l.mu.Lock()
			c := l.conn
			l.mu.Unlock()
			if c != nil {
				c.Close()
			}
			h.log.Info("session cleaned up", logging.F("session", shortID(s.ID())))
		}
	})

	api, err := httpapi.New(httpapi.Options{
		Config:   o.Config,
		Log:      log,
		Verifier: verifier,
		Limits:   limits,
		Upgrade:  h.upgrade,
		Session:  h.runSession,
	})
	if err != nil {
		return nil, err
	}
	h.http = api
	return h, nil
}

// Shell returns the resolved shell.
func (h *Host) Shell() shell.Spec { return h.shellSpec }

// Sessions exposes the session manager for the `hssh sessions` view.
func (h *Host) Sessions() *sessions.Manager { return h.mgr }

// WorkDir is the default working directory new sessions start in.
func (h *Host) WorkDir() string { return h.workDir }

// TCPAddr returns the bound native TCP listener address, if enabled.
func (h *Host) TCPAddr() string {
	if h.tcpLn == nil {
		return ""
	}
	return h.tcpLn.Addr().String()
}

// BindHost is the address the host was configured to listen on.
func (h *Host) BindHost() string { return h.cfg.Host }

// Start binds the listener and begins serving in the background.
func (h *Host) Start() (string, error) {
	addr, err := h.http.Listen()
	if err != nil {
		return "", err
	}
	go func() {
		if err := h.http.Serve(); err != nil {
			h.log.Error("http server stopped", logging.F("reason", err.Error()))
		}
	}()
	if _, err := h.startTCPListener(); err != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = h.http.Shutdown(ctx)
		return "", err
	}
	h.startBackgroundWatchers()
	return addr.String(), nil
}

// startBackgroundWatchers runs the idle and slow-client sweeps.
func (h *Host) startBackgroundWatchers() {
	if h.cfg.IdleTimeout > 0 {
		go func() {
			t := time.NewTicker(15 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-h.stopped:
					return
				case now := <-t.C:
					for _, id := range h.mgr.Sweep(now) {
						h.log.Info("closing idle session",
							logging.F("session", shortID(id)),
							logging.F("idle_timeout", h.cfg.IdleTimeout.String()),
						)
						h.closeSession(id, "idle timeout")
					}
				}
			}
		}()
	}
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-h.stopped:
				return
			case now := <-t.C:
				ids := h.liveIDs()
				for _, id := range ids {
					if l, ok := h.lookup(id); ok && l.ts.CheckSlowClient(now) {
						h.closeSession(id, "slow client")
					}
				}
			}
		}
	}()
}

// Wait blocks until the host is stopped.
func (h *Host) Wait() { <-h.stopped }

// Shutdown stops the listener, terminates every PTY and waits for the shells
// to be reaped.
func (h *Host) Shutdown(ctx context.Context) error {
	var err error
	h.stopOnce.Do(func() {
		h.closing.Store(true)
		close(h.stopped)
		if h.tcpLn != nil {
			_ = h.tcpLn.Close()
		}
		err = h.http.Shutdown(ctx)

		ids := h.liveIDs()

		for _, id := range ids {
			if l, ok := h.lookup(id); ok {
				h.log.Info("terminating session", logging.F("session", shortID(id)),
					logging.F("reason", "server shutdown"))
				if l.sink != nil {
					l.sink.Close()
				}
				l.ts.Close()
				l.mu.Lock()
				c := l.conn
				l.mu.Unlock()
				if c != nil {
					c.Close()
				}
			}
			// Remove fires the close hook (idempotent with the closes above)
			// so the session table does not leak entries across restarts.
			_, _ = h.mgr.Remove(id)
		}
		h.log.Info("server stopped",
			logging.F("sessions", len(ids)))
	})
	return err
}

// liveIDs snapshots the ids of the live sessions.
func (h *Host) liveIDs() []string {
	h.liveMu.Lock()
	defer h.liveMu.Unlock()
	ids := make([]string, 0, len(h.live))
	for id := range h.live {
		ids = append(ids, id)
	}
	return ids
}

// closeSession removes a session, which triggers the manager's close hook and
// therefore the PTY teardown.
func (h *Host) closeSession(id, reason string) {
	h.log.Info("closing session",
		logging.F("session", shortID(id)),
		logging.F("reason", reason))
	if _, err := h.mgr.Remove(id); err != nil {
		h.log.Debug("close session", logging.F("session", shortID(id)),
			logging.F("reason", err.Error()))
	}
}

// register puts a new session into the live table.
func (h *Host) register(l *liveSession) {
	h.liveMu.Lock()
	h.live[l.sess.ID()] = l
	h.liveMu.Unlock()
}

// lookup returns the live session for an id.
func (h *Host) lookup(id string) (*liveSession, bool) {
	h.liveMu.Lock()
	defer h.liveMu.Unlock()
	l, ok := h.live[id]
	return l, ok
}

// upgrade performs the WebSocket handshake with the configured hardening.
func (h *Host) upgrade(w http.ResponseWriter, r *http.Request) (*wsx.Conn, error) {
	if h.closing.Load() {
		http.Error(w, "server is shutting down", http.StatusServiceUnavailable)
		return nil, errors.New("server is shutting down")
	}
	if h.limiter.Enabled() && !h.limiter.Allow(remoteAddr(r)) {
		w.Header().Set("Retry-After", "10")
		http.Error(w, "too many connection attempts", http.StatusTooManyRequests)
		h.recordAudit("ratelimit", remoteAddr(r), "upgrade", false)
		return nil, errors.New("rate limit exceeded")
	}
	if h.cfg.MaxSessions > 0 && h.mgr.Count() >= h.cfg.MaxSessions {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "session limit reached", http.StatusServiceUnavailable)
		return nil, sessions.ErrFull
	}

	// Reject clients that do not negotiate HSSH's subprotocol before hijacking
	// the HTTP response so a plain WebSocket client gets a clean HTTP 400.
	hasSubproto := false
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(v, ",") {
			if strings.TrimSpace(part) == wsx.ProtocolSubprotocol {
				hasSubproto = true
				break
			}
		}
	}
	if !hasSubproto {
		http.Error(w, "unsupported websocket subprotocol", http.StatusBadRequest)
		return nil, errors.New("unsupported websocket subprotocol")
	}

	up := wsx.Upgrader(h.limits, h.originCheck)
	ws, err := up.Upgrade(w, r, nil)
	if err != nil {
		return nil, err
	}
	return wsx.NewConn(ws, h.limits), nil
}

// originCheck validates the Host header against the bound address. HSSH v1 is
// CLI only, so a mismatched Host usually means DNS rebinding by a browser.
func (h *Host) originCheck(r *http.Request) bool {
	if !wsx.DefaultOriginCheck(r) {
		h.log.Warn("rejected cross-origin websocket",
			logging.F("origin", r.Header.Get("Origin")),
			logging.F("host", r.Host))
		return false
	}
	return true
}

// sessionDir returns the working directory for a new session. With
// per-session isolation each client gets its own directory under the single
// HSSH home (~/.hssh/sessions/<id>), so `cd` in one session never changes
// another's starting point and nothing is scattered across $HOME or /tmp.
func (h *Host) sessionDir(id string) string {
	if !h.cfg.PerSessionCwd {
		return h.workDir
	}
	h.scratchMu.Lock()
	defer h.scratchMu.Unlock()
	if h.scratchRoot == "" {
		// Single home for all HSSH disk state. HSSH_DIR overrides it in
		// tests. No more /tmp/hssh-sessions-* or <workdir>/.hssh-sessions-*.
		if _, err := config.EnsureHSSHDir(); err != nil {
			h.log.Warn("per-session cwd unavailable",
				logging.F("reason", err.Error()))
			h.cfg.PerSessionCwd = false
			return h.workDir
		}
		h.scratchRoot = config.SessionsRoot()
		h.log.Debug("scratch root", logging.F("path", h.scratchRoot))
	}
	dir := filepath.Join(h.scratchRoot, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		h.log.Warn("per-session cwd failed",
			logging.F("session", shortID(id)),
			logging.F("reason", err.Error()))
		return h.workDir
	}
	return dir
}

func shortID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}
