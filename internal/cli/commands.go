package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hssh/hssh/internal/client"
	"github.com/hssh/hssh/internal/config"
	"github.com/hssh/hssh/internal/hostkey"
	"github.com/hssh/hssh/internal/logging"
	"github.com/hssh/hssh/internal/protocol"
	"github.com/hssh/hssh/internal/recording"
	"github.com/hssh/hssh/internal/sshconfig"
)

// resolveTargetWithProfiles checks saved ~/.hssh/profiles.json first (for
// non-URL names) and then ~/.hssh/config aliases.
func resolveTargetWithProfiles(target string) (string, sshconfig.Entry) {
	if !strings.Contains(target, "://") {
		if ps, err := config.LoadProfiles(config.ProfilesPath()); err == nil {
			if prof, ok := ps.Get(target); ok {
				return prof.URL, sshconfig.Entry{
					URL:                   prof.URL,
					CAFile:                prof.CAFile,
					IdentityFile:          prof.IdentityFile,
					Cwd:                   prof.Cwd,
					Term:                  prof.Term,
					StrictHostKeyChecking: prof.StrictHostKeyChecking,
				}
			}
		}
	}
	sc, _ := sshconfig.Load(sshconfig.DefaultPath())
	return sc.ResolveTarget(target)
}

// runKnownHosts manages ~/.hssh/known_hosts entries.
// Usage: hssh known-hosts [list | add <host> <fp> | rm <host> | revoke <host> <fp>]
func (a *App) runKnownHosts(argv []string) int {
	spec := FlagSpec{Values: []string{"file"}}
	f, err := Parse(argv, spec)
	if err != nil {
		if errors.Is(err, ErrHelp) {
			fmt.Fprintln(a.Out, "usage: hssh known-hosts [--file path] [list | add <host> <fp> | rm <host> | revoke <host> <fp>]")
			return 0
		}
		a.errf("%v", err)
		return 2
	}
	khPath := f.String("file", hostkey.DefaultKnownHostsPath())
	kh := &hostkey.KnownHosts{Path: khPath}
	sub := f.Arg(0)
	if sub == "" {
		sub = "list"
	}
	switch sub {
	case "list", "ls":
		entries, err := kh.Load()
		if err != nil {
			if os.IsNotExist(err) {
				fmt.Fprintf(a.Out, "No known_hosts entries (%s)\n", khPath)
				return 0
			}
			a.errf("%v", err)
			return 1
		}
		if len(entries) == 0 {
			fmt.Fprintf(a.Out, "No known_hosts entries (%s)\n", khPath)
			return 0
		}
		for _, e := range entries {
			if e.Revoked {
				fmt.Fprintf(a.Out, "@revoked %s %s\n", e.Host, e.Fingerprint)
			} else {
				fmt.Fprintf(a.Out, "%s %s\n", e.Host, e.Fingerprint)
			}
		}
		return 0
	case "add":
		host, fp := f.Arg(1), f.Arg(2)
		if host == "" || fp == "" {
			a.errf("usage: hssh known-hosts add <host> <fingerprint>")
			return 2
		}
		if err := kh.Trust(host, fp); err != nil {
			a.errf("%v", err)
			return 1
		}
		fmt.Fprintf(a.Out, "Added %s %s\n", host, fp)
		return 0
	case "rm", "remove":
		host := f.Arg(1)
		if host == "" {
			a.errf("usage: hssh known-hosts rm <host>")
			return 2
		}
		n, err := kh.Remove(host)
		if err != nil {
			a.errf("%v", err)
			return 1
		}
		fmt.Fprintf(a.Out, "Removed %d entr(y/ies) for %s\n", n, host)
		return 0
	case "revoke":
		host, fp := f.Arg(1), f.Arg(2)
		if host == "" || fp == "" {
			a.errf("usage: hssh known-hosts revoke <host> <fingerprint>")
			return 2
		}
		if err := kh.Revoke(host, fp); err != nil {
			a.errf("%v", err)
			return 1
		}
		fmt.Fprintf(a.Out, "Revoked %s %s\n", host, fp)
		return 0
	default:
		a.errf("usage: hssh known-hosts [list | add <host> <fp> | rm <host> | revoke <host> <fp>]")
		return 2
	}
}

// runConfig inspects ~/.hssh/config aliases and resolved directives.
// Usage: hssh config [list | show <alias>]
func (a *App) runConfig(argv []string) int {
	spec := FlagSpec{Values: []string{"file"}}
	f, err := Parse(argv, spec)
	if err != nil {
		if errors.Is(err, ErrHelp) {
			fmt.Fprintln(a.Out, "usage: hssh config [--file path] [list | show <alias>]")
			return 0
		}
		a.errf("%v", err)
		return 2
	}
	cfgPath := f.String("file", sshconfig.DefaultPath())
	sc, err := sshconfig.Load(cfgPath)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	sub := f.Arg(0)
	if sub == "" {
		sub = "list"
	}
	switch sub {
	case "list", "ls":
		if len(sc.Entries) == 0 {
			fmt.Fprintf(a.Out, "No host entries in %s\n", cfgPath)
			return 0
		}
		for _, e := range sc.Entries {
			target := e.URL
			if target == "" {
				target = e.HostName
			}
			fmt.Fprintf(a.Out, "%-20s %s\n", strings.Join(e.Patterns, " "), target)
		}
		return 0
	case "show":
		alias := f.Arg(1)
		if alias == "" {
			a.errf("usage: hssh config show <alias>")
			return 2
		}
		resolved, e := sc.ResolveTarget(alias)
		fmt.Fprintf(a.Out, "alias:                 %s\n", alias)
		fmt.Fprintf(a.Out, "resolved_target:       %s\n", resolved)
		if e.HostName != "" {
			fmt.Fprintf(a.Out, "hostname:              %s\n", e.HostName)
		}
		if e.Port != 0 {
			fmt.Fprintf(a.Out, "port:                  %d\n", e.Port)
		}
		if e.TLS {
			fmt.Fprintf(a.Out, "tls:                   yes\n")
		}
		if e.IdentityFile != "" {
			fmt.Fprintf(a.Out, "identity_file:         %s\n", e.IdentityFile)
		}
		if e.CAFile != "" {
			fmt.Fprintf(a.Out, "ca_file:               %s\n", e.CAFile)
		}
		if e.Cwd != "" {
			fmt.Fprintf(a.Out, "cwd:                   %s\n", e.Cwd)
		}
		if e.Term != "" {
			fmt.Fprintf(a.Out, "term:                  %s\n", e.Term)
		}
		if e.StrictHostKeyChecking != "" {
			fmt.Fprintf(a.Out, "strict_host_key_check: %s\n", e.StrictHostKeyChecking)
		}
		for _, lf := range e.LocalForwards {
			fmt.Fprintf(a.Out, "local_forward:         %s\n", lf)
		}
		for _, rf := range e.RemoteForwards {
			fmt.Fprintf(a.Out, "remote_forward:        %s\n", rf)
		}
		for _, df := range e.DynamicForwards {
			fmt.Fprintf(a.Out, "dynamic_forward:       %s\n", df)
		}
		return 0
	default:
		a.errf("usage: hssh config [list | show <alias>]")
		return 2
	}
}

// runProfile manages saved connection profiles (~/.hssh/profiles.json).
// Usage: hssh profile [list | show <name> | add <name> <url> [opts] | rm <name>]
func (a *App) runProfile(argv []string) int {
	spec := FlagSpec{Values: []string{"file", "ca", "identity", "cwd", "term", "strict-host-key", "desc"}}
	f, err := Parse(argv, spec)
	if err != nil {
		if errors.Is(err, ErrHelp) {
			fmt.Fprintln(a.Out, "usage: hssh profile [--file path] [list | show <name> | add <name> <url> [opts] | rm <name>]")
			return 0
		}
		a.errf("%v", err)
		return 2
	}
	st, err := config.LoadProfiles(f.String("file", config.ProfilesPath()))
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	sub := f.Arg(0)
	if sub == "" {
		sub = "list"
	}
	switch sub {
	case "list", "ls":
		list := st.List()
		if len(list) == 0 {
			fmt.Fprintf(a.Out, "No saved profiles (%s)\n", st.Path)
			return 0
		}
		for _, p := range list {
			if p.Description != "" {
				fmt.Fprintf(a.Out, "%-16s %-32s %s\n", p.Name, p.URL, p.Description)
			} else {
				fmt.Fprintf(a.Out, "%-16s %s\n", p.Name, p.URL)
			}
		}
		return 0
	case "show":
		name := f.Arg(1)
		if name == "" {
			a.errf("usage: hssh profile show <name>")
			return 2
		}
		p, ok := st.Get(name)
		if !ok {
			a.errf("profile %q not found", name)
			return 1
		}
		raw, _ := json.MarshalIndent(p, "", "  ")
		fmt.Fprintln(a.Out, string(raw))
		return 0
	case "add":
		name, rawURL := f.Arg(1), f.Arg(2)
		if name == "" || rawURL == "" {
			a.errf("usage: hssh profile add <name> <url> [--ca=...] [--identity=...] [--cwd=...] [--strict-host-key=...]")
			return 2
		}
		if p := f.String("strict-host-key", ""); p != "" {
			if _, err := hostkey.ParsePolicy(p); err != nil {
				a.errf("%v", err)
				return 2
			}
		}
		if err := st.Add(config.Profile{
			Name:                  name,
			URL:                   rawURL,
			CAFile:                f.String("ca", ""),
			IdentityFile:          f.String("identity", ""),
			Cwd:                   f.String("cwd", ""),
			Term:                  f.String("term", ""),
			StrictHostKeyChecking: f.String("strict-host-key", ""),
			Description:           f.String("desc", ""),
		}); err != nil {
			a.errf("%v", err)
			return 2
		}
		if err := st.Save(); err != nil {
			a.errf("%v", err)
			return 1
		}
		fmt.Fprintf(a.Out, "Saved profile %q -> %s\n", name, rawURL)
		return 0
	case "rm", "remove":
		name := f.Arg(1)
		if name == "" {
			a.errf("usage: hssh profile rm <name>")
			return 2
		}
		if err := st.Remove(name); err != nil {
			a.errf("%v", err)
			return 1
		}
		if err := st.Save(); err != nil {
			a.errf("%v", err)
			return 1
		}
		fmt.Fprintf(a.Out, "Removed profile %q\n", name)
		return 0
	default:
		a.errf("usage: hssh profile [list | show <name> | add <name> <url> | rm <name>]")
		return 2
	}
}

// runKill terminates a remote session by ID or unique prefix via RPC sessions.kill.
func (a *App) runKill(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target, sessionID := f.Arg(0), f.Arg(1)
	if target == "" || sessionID == "" {
		a.errf("usage: hssh kill <target> <session-id>")
		return 2
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()

	if err := cl.KillSession(sessionID); err != nil {
		a.errf("kill failed: %v", err)
		return 1
	}
	fmt.Fprintf(a.Out, "Killed session %s\n", sessionID)
	return 0
}

// httpBaseURL converts ws:// and wss:// URLs into http:// and https:// URLs
// so HTTP discovery/metrics calls work with WebSocket targets.
func httpBaseURL(raw string) string {
	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "ws://"):
		return "http://" + raw[len("ws://"):]
	case strings.HasPrefix(lower, "wss://"):
		return "https://" + raw[len("wss://"):]
	default:
		return raw
	}
}

func isLoopbackBaseURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// runInfo displays host status, runtime metrics, and RPC system.info.
func (a *App) runInfo(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target := f.String("url", f.Arg(0))
	if target == "" {
		a.errf("usage: hssh info <target>")
		return 2
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()

	resp, err := cl.CallRPC("system.info", "")
	if err != nil {
		a.errf("info failed: %v", err)
		return 1
	}
	var sys map[string]any
	_ = json.Unmarshal([]byte(resp.Result), &sys)

	p := a.printer
	p.Title("HSSH Host Info", protocol.VersionString)
	p.Field("target", target)
	if cl.HostFingerprint != "" {
		p.Field("host key", cl.HostFingerprint)
	}
	if cl.AuthMethod != "" {
		p.Field("auth used", cl.AuthMethod)
	}
	for _, k := range []string{"version", "protocol", "os", "arch", "shell", "workdir", "sessions", "readonly", "disable_exec", "disable_fileops", "disable_forward"} {
		if v, ok := sys[k]; ok {
			p.Field(k, fmt.Sprint(v))
		}
	}

	resolvedURL, aliasEntry := resolveTargetWithProfiles(target)
	metricsBase := httpBaseURL(resolvedURL)
	isHTTPS := strings.HasPrefix(strings.ToLower(metricsBase), "https://")
	hc := &http.Client{Timeout: 5 * time.Second}
	if isHTTPS {
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: f.Bool("insecure"),
		}
		if caFile := f.String("ca", aliasEntry.CAFile); caFile != "" {
			pem, perr := os.ReadFile(caFile)
			if perr != nil {
				a.errf("metrics: read CA file: %v", perr)
			} else {
				pool := x509.NewCertPool()
				if pool.AppendCertsFromPEM(pem) {
					tlsCfg.RootCAs = pool
				} else {
					a.errf("metrics: no certificates found in %s", caFile)
				}
			}
		}
		hc.Transport = &http.Transport{TLSClientConfig: tlsCfg}
	}
	mreq, mreqErr := http.NewRequest(http.MethodGet, strings.TrimSuffix(metricsBase, "/")+"/api/metrics", nil)
	if mreqErr == nil && (isHTTPS || isLoopbackBaseURL(metricsBase)) {
		if tok := f.String("token", os.Getenv("HSSH_TOKEN")); tok != "" {
			mreq.Header.Set("Authorization", "Bearer "+tok)
		} else if pw := f.String("password", os.Getenv("HSSH_PASSWORD")); pw != "" {
			mreq.SetBasicAuth("hssh", pw)
		}
	}
	if mreqErr == nil {
		if mr, merr := hc.Do(mreq); merr == nil {
			defer mr.Body.Close()
			if mr.StatusCode == http.StatusOK {
				var metrics map[string]any
				if b, rerr := io.ReadAll(io.LimitReader(mr.Body, 64<<10)); rerr == nil && json.Unmarshal(b, &metrics) == nil {
					if u, ok := metrics["uptime_seconds"].(float64); ok {
						p.Field("uptime", humanDuration(time.Duration(u)*time.Second))
					}
					if g, ok := metrics["goroutines"].(float64); ok {
						p.Field("goroutines", fmt.Sprintf("%.0f", g))
					}
					if h, ok := metrics["heap_alloc_bytes"].(float64); ok {
						p.Field("heap alloc", formatBytes(int64(h)))
					}
					if c, ok := metrics["connections_total"].(float64); ok {
						p.Field("connections total", fmt.Sprintf("%.0f", c))
					}
				}
			}
		}
	}
	return 0
}

// runDiag runs end-to-end connection diagnostics (DNS, TCP RTT, TLS, /health,
// WebSocket upgrade latency, and Ed25519 hostkey fingerprint).
func (a *App) runDiag(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target := f.String("url", f.Arg(0))
	if target == "" {
		a.errf("usage: hssh diag <target>")
		return 2
	}
	resolved, aliasEntry := resolveTargetWithProfiles(target)
	if !strings.Contains(resolved, "://") {
		resolved = "http://" + resolved
	}
	u, err := url.Parse(resolved)
	if err != nil || u.Hostname() == "" {
		a.errf("invalid target %q", target)
		return 2
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" || u.Scheme == "wss" {
			port = "443"
		} else {
			port = "8080"
		}
	}
	addr := net.JoinHostPort(host, port)
	p := a.printer
	p.Title("HSSH Diagnostics", protocol.VersionString)
	p.Field("target", resolved)

	// 1. DNS lookup.
	t0 := time.Now()
	ips, err := net.DefaultResolver.LookupHost(context.Background(), host)
	dnsRTT := time.Since(t0)
	if err != nil {
		p.Failure(fmt.Sprintf("DNS lookup failed for %s: %v", host, err))
		return 1
	}
	p.Success(fmt.Sprintf("DNS  %s -> %s (%s)", host, strings.Join(ips, ", "), dnsRTT.Round(time.Microsecond)))

	// 2. TCP connect.
	t0 = time.Now()
	nc, err := net.DialTimeout("tcp", addr, 5*time.Second)
	tcpRTT := time.Since(t0)
	if err != nil {
		p.Failure(fmt.Sprintf("TCP  %s failed: %v", addr, err))
		return 1
	}
	_ = nc.Close()
	p.Success(fmt.Sprintf("TCP  %s connected (%s)", addr, tcpRTT.Round(time.Microsecond)))

	// 3. Optional TLS handshake details.
	caFile := f.String("ca", aliasEntry.CAFile)
	if u.Scheme == "https" || u.Scheme == "wss" {
		t0 = time.Now()
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         host,
			InsecureSkipVerify: f.Bool("insecure"),
		}
		if caFile != "" {
			if pem, perr := os.ReadFile(caFile); perr == nil {
				pool := x509.NewCertPool()
				if pool.AppendCertsFromPEM(pem) {
					tlsCfg.RootCAs = pool
				}
			}
		}
		tc, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, tlsCfg)
		tlsRTT := time.Since(t0)
		if err != nil {
			p.Failure(fmt.Sprintf("TLS  handshake failed: %v", err))
		} else {
			st := tc.ConnectionState()
			certNote := "no peer cert"
			if len(st.PeerCertificates) > 0 {
				cert := st.PeerCertificates[0]
				days := int(time.Until(cert.NotAfter).Hours() / 24)
				certNote = fmt.Sprintf("CN=%s expires in %dd", cert.Subject.CommonName, days)
			}
			_ = tc.Close()
			p.Success(fmt.Sprintf("TLS  version=0x%04x %s (%s)", st.Version, certNote, tlsRTT.Round(time.Microsecond)))
		}
	}

	// 4. Full HSSH /health + WebSocket upgrade + hostkey challenge latency.
	t0 = time.Now()
	cfg := &config.ClientConfig{
		URL:                   resolved,
		Password:              f.String("password", os.Getenv("HSSH_PASSWORD")),
		Token:                 f.String("token", os.Getenv("HSSH_TOKEN")),
		CAFile:                caFile,
		IdentityFile:          f.String("identity", aliasEntry.IdentityFile),
		StrictHostKeyChecking: f.String("strict-host-key", aliasEntry.StrictHostKeyChecking),
		Insecure:              f.Bool("insecure"),
		Timeout:               10 * time.Second,
	}
	cl, err := client.New(client.Options{Config: cfg, Log: logging.Discard(), In: a.In, Out: a.Out})
	if err != nil {
		p.Failure(fmt.Sprintf("WS   init failed: %v", err))
		return 1
	}
	if err := cl.Connect(); err != nil {
		p.Failure(fmt.Sprintf("WS   connect failed: %v", err))
		return 1
	}
	wsRTT := time.Since(t0)
	defer cl.CloseConn()

	p.Success(fmt.Sprintf("WS   handshake + auth (%s) OK (%s)", cl.AuthMethod, wsRTT.Round(time.Microsecond)))
	if cl.Detected != nil {
		p.Field("host version", cl.Detected.Version+" ("+cl.Detected.Protocol+")")
		p.Field("auth policy", cl.Detected.Auth)
	}
	if cl.HostFingerprint != "" {
		p.Field("host key fp", cl.HostFingerprint)
	}
	return 0
}

// parseCPSpec splits a "host:remote" SCP-style argument.
// Supports aliases ("prod:dir/file.txt"), HTTP(S) URLs with port
// ("http://host:8080:dir/file.txt"), HTTP(S) URLs without port
// ("https://host:file.txt"), and IPv6 ("http://[::1]:8080:file.txt").
func parseCPSpec(spec string) (target, remotePath string, isRemote bool) {
	if schemeEnd := strings.Index(spec, "://"); schemeEnd > 0 {
		idx := schemeEnd + 3
		rest := spec[idx:]
		// Handle IPv6 literal authority [::1]...
		if strings.HasPrefix(rest, "[") {
			closeBracket := strings.IndexByte(rest, ']')
			if closeBracket < 0 {
				return spec, "", false
			}
			afterBracket := rest[closeBracket+1:]
			// [::1]:8080:path
			if strings.HasPrefix(afterBracket, ":") {
				if p2 := strings.IndexByte(afterBracket[1:], ':'); p2 >= 0 {
					split := closeBracket + 1 + 1 + p2
					return spec[:idx+split], rest[split+1:], true
				}
				// [::1]:path (non-numeric)
				seg := afterBracket[1:]
				if slash := strings.IndexByte(seg, '/'); slash >= 0 {
					seg = seg[:slash]
				}
				if seg != "" && !isAllDigits(seg) {
					split := closeBracket + 1
					return spec[:idx+split], rest[split+1:], true
				}
			}
			return spec, "", false
		}
		// Non-IPv6 authority.
		p1 := strings.IndexByte(rest, ':')
		if p1 < 0 {
			return spec, "", false
		}
		slash := strings.IndexByte(rest, '/')
		if slash >= 0 && p1 > slash {
			// Colon only appears inside URL path, not as remote separator.
			return spec, "", false
		}
		afterP1 := rest[p1+1:]
		if p2 := strings.IndexByte(afterP1, ':'); p2 >= 0 {
			if slash < 0 || (p1+1+p2) < slash {
				split := p1 + 1 + p2
				return spec[:idx+split], rest[split+1:], true
			}
		}
		seg := afterP1
		if slash >= 0 {
			seg = rest[p1+1 : slash]
		}
		if seg != "" && !isAllDigits(seg) {
			return spec[:idx+p1], rest[p1+1:], true
		}
		return spec, "", false
	}
	// Plain alias:path (ignore Windows drive letters like C:\foo and paths containing '/').
	i := strings.IndexByte(spec, ':')
	if i > 1 && !strings.ContainsRune(spec[:i], '/') {
		return spec[:i], spec[i+1:], true
	}
	return spec, "", false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// runCP is a unified SCP-style copy command supporting local->remote and
// remote->local transfers, including recursive directory copy (-r).
func (a *App) runCP(argv []string) int {
	spec := connectFlags.Merge(FlagSpec{Bools: []string{"recursive"}})
	f, err := Parse(argv, spec)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	src, dst := f.Arg(0), f.Arg(1)
	if src == "" || dst == "" {
		a.errf("usage: hssh cp [-r] <local> <target:remote> | <target:remote> <local>")
		return 2
	}
	srcTarget, srcPath, srcRemote := parseCPSpec(src)
	dstTarget, dstPath, dstRemote := parseCPSpec(dst)
	if srcRemote == dstRemote {
		a.errf("exactly one of source or destination must be remote (target:path)")
		return 2
	}
	recursive := f.Bool("recursive")

	target := srcTarget
	if dstRemote {
		target = dstTarget
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()

	if dstRemote {
		if dstPath == "" {
			dstPath = filepath.Base(src)
		}
		if recursive {
			files, bytes, err := cl.FilePutDir(src, dstPath)
			if err != nil {
				a.errf("cp -r upload failed: %v", err)
				return 1
			}
			fmt.Fprintf(a.Out, "Uploaded %d file(s), %d bytes -> %s:%s\n", files, bytes, dstTarget, dstPath)
			return 0
		}
		n, sha, err := cl.FilePut(src, dstPath)
		if err != nil {
			a.errf("cp upload failed: %v", err)
			return 1
		}
		fmt.Fprintf(a.Out, "Uploaded %s -> %s:%s (%d bytes, sha256=%s)\n", src, dstTarget, dstPath, n, sha[:12])
		return 0
	}

	// Remote -> local.
	if recursive {
		files, bytes, err := cl.FileGetDir(srcPath, dst)
		if err != nil {
			a.errf("cp -r download failed: %v", err)
			return 1
		}
		fmt.Fprintf(a.Out, "Downloaded %d file(s), %d bytes <- %s:%s\n", files, bytes, srcTarget, srcPath)
		return 0
	}
	localDst := dst
	if fi, err := os.Stat(dst); err == nil && fi.IsDir() {
		localDst = filepath.Join(dst, filepath.Base(srcPath))
	}
	n, sha, err := cl.FileGet(srcPath, localDst)
	if err != nil {
		a.errf("cp download failed: %v", err)
		return 1
	}
	fmt.Fprintf(a.Out, "Downloaded %s:%s -> %s (%d bytes, sha256=%s)\n", srcTarget, srcPath, localDst, n, sha[:12])
	return 0
}

// runReplayVerify verifies the SHA-256 integrity footer of a session recording.
func (a *App) runReplayVerify(argv []string) int {
	if len(argv) < 1 || argv[0] == "" {
		a.errf("usage: hssh replay-verify <recording-file>")
		return 2
	}
	res, err := recording.Verify(argv[0])
	if err != nil {
		a.errf("replay verify FAILED: %v", err)
		return 1
	}
	fmt.Fprintf(a.Out, "Recording OK: %d events, %dx%d, sha256=%s (%s)\n",
		res.Events, res.Header.Width, res.Header.Height, res.SHA256[:12], argv[0])
	return 0
}

// runMkdir creates a remote directory.
func (a *App) runMkdir(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target, rpath := f.Arg(0), f.Arg(1)
	if target == "" || rpath == "" {
		a.errf("usage: hssh mkdir <target> <remote-path>")
		return 2
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()
	if err := cl.FileMkdir(rpath); err != nil {
		a.errf("%v", err)
		return 1
	}
	fmt.Fprintf(a.Out, "Created %s\n", rpath)
	return 0
}

// runRm removes a remote file or directory.
func (a *App) runRm(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target, rpath := f.Arg(0), f.Arg(1)
	if target == "" || rpath == "" {
		a.errf("usage: hssh rm <target> <remote-path>")
		return 2
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()
	if err := cl.FileRemove(rpath); err != nil {
		a.errf("%v", err)
		return 1
	}
	fmt.Fprintf(a.Out, "Removed %s\n", rpath)
	return 0
}

// runMv moves or renames a remote file or directory.
func (a *App) runMv(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target, src, dst := f.Arg(0), f.Arg(1), f.Arg(2)
	if target == "" || src == "" || dst == "" {
		a.errf("usage: hssh mv <target> <src> <dst>")
		return 2
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()
	if err := cl.FileRename(src, dst); err != nil {
		a.errf("%v", err)
		return 1
	}
	fmt.Fprintf(a.Out, "Moved %s -> %s\n", src, dst)
	return 0
}

// runStat prints metadata for a remote file or directory.
func (a *App) runStat(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target, rpath := f.Arg(0), f.Arg(1)
	if target == "" || rpath == "" {
		a.errf("usage: hssh stat <target> <remote-path>")
		return 2
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()
	st, err := cl.FileStat(rpath)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	kind := "file"
	if st.IsDir {
		kind = "dir"
	}
	fmt.Fprintf(a.Out, "%s  type=%s  size=%d  mode=%04o  mtime=%s\n",
		st.Path, kind, st.Size, st.Mode, time.Unix(st.ModTime, 0).UTC().Format(time.RFC3339))
	return 0
}
