// Package sshconfig implements an OpenSSH-style ~/.hssh/config parser supporting
// Host aliases, wildcards, ports, identity files, TLS/CA options, forwarding
// rules, and per-host strict host key checking policies.
package sshconfig

import (
	"bufio"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// Entry holds the resolved configuration directives for a host alias.
type Entry struct {
	Patterns              []string
	HostName              string
	URL                   string
	Port                  int
	TLS                   bool
	IdentityFile          string
	CAFile                string
	Term                  string
	Cwd                   string
	StrictHostKeyChecking string
	Proxy                 string
	LocalForwards         []string
	RemoteForwards        []string
	DynamicForwards       []string
}

// File represents a parsed SSH-style configuration file.
type File struct {
	Entries []*Entry
}

// DefaultPath returns ~/.hssh/config (respecting HSSH_DIR).
func DefaultPath() string {
	if d := os.Getenv("HSSH_DIR"); d != "" {
		return filepath.Join(d, "config")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".hssh", "config")
}

// Load parses the configuration file at p. If the file does not exist, an empty
// File and nil error are returned.
func Load(p string) (*File, error) {
	if p == "" {
		return &File{}, nil
	}
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return &File{}, nil
		}
		return nil, err
	}
	defer f.Close()

	cfg := &File{}
	var cur *Entry

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val := splitDirective(line)
		if key == "" {
			continue
		}
		k := strings.ToLower(key)
		if k == "host" {
			cur = &Entry{Patterns: strings.Fields(val)}
			cfg.Entries = append(cfg.Entries, cur)
			continue
		}
		if cur == nil {
			cur = &Entry{Patterns: []string{"*"}}
			cfg.Entries = append(cfg.Entries, cur)
		}
		switch k {
		case "hostname":
			cur.HostName = val
		case "url":
			cur.URL = val
		case "port":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("sshconfig:%d: invalid port %q", lineNo, val)
			}
			cur.Port = n
		case "tls":
			cur.TLS = strings.EqualFold(val, "yes") || strings.EqualFold(val, "true") || val == "1"
		case "identityfile":
			cur.IdentityFile = expandHome(val)
		case "cafile":
			cur.CAFile = expandHome(val)
		case "term":
			cur.Term = val
		case "cwd":
			cur.Cwd = val
		case "stricthostkeychecking":
			cur.StrictHostKeyChecking = strings.ToLower(val)
		case "proxy", "proxyjump":
			cur.Proxy = val
		case "localforward":
			cur.LocalForwards = append(cur.LocalForwards, val)
		case "remoteforward":
			cur.RemoteForwards = append(cur.RemoteForwards, val)
		case "dynamicforward":
			cur.DynamicForwards = append(cur.DynamicForwards, val)
		}
	}
	return cfg, sc.Err()
}

// Resolve merges all matching Host blocks for alias using OpenSSH "first match
// wins" semantics for scalar directives and accumulation for forwards.
func (f *File) Resolve(alias string) Entry {
	var out Entry
	if f == nil {
		return out
	}
	for _, e := range f.Entries {
		if !matchesAny(e.Patterns, alias) {
			continue
		}
		if out.HostName == "" && e.HostName != "" {
			out.HostName = e.HostName
		}
		if out.URL == "" && e.URL != "" {
			out.URL = e.URL
		}
		if out.Port == 0 && e.Port != 0 {
			out.Port = e.Port
		}
		if !out.TLS && e.TLS {
			out.TLS = true
		}
		if out.IdentityFile == "" && e.IdentityFile != "" {
			out.IdentityFile = e.IdentityFile
		}
		if out.CAFile == "" && e.CAFile != "" {
			out.CAFile = e.CAFile
		}
		if out.Term == "" && e.Term != "" {
			out.Term = e.Term
		}
		if out.Cwd == "" && e.Cwd != "" {
			out.Cwd = e.Cwd
		}
		if out.StrictHostKeyChecking == "" && e.StrictHostKeyChecking != "" {
			out.StrictHostKeyChecking = e.StrictHostKeyChecking
		}
		if out.Proxy == "" && e.Proxy != "" {
			out.Proxy = e.Proxy
		}
		out.LocalForwards = append(out.LocalForwards, e.LocalForwards...)
		out.RemoteForwards = append(out.RemoteForwards, e.RemoteForwards...)
		out.DynamicForwards = append(out.DynamicForwards, e.DynamicForwards...)
	}
	return out
}

// ResolveTarget turns a host alias into a URL when a matching Host block defines
// URL or HostName. If nothing matches, target is returned unchanged.
func (f *File) ResolveTarget(target string) (string, Entry) {
	e := f.Resolve(target)
	if strings.Contains(target, "://") {
		return target, e
	}
	if e.URL != "" {
		return e.URL, e
	}
	if e.HostName != "" {
		scheme := "http"
		if e.TLS {
			scheme = "https"
		}
		port := e.Port
		if port == 0 {
			port = 8080
		}
		return fmt.Sprintf("%s://%s:%d", scheme, e.HostName, port), e
	}
	return target, e
}

func matchesAny(patterns []string, alias string) bool {
	matched := false
	for _, p := range patterns {
		neg := strings.HasPrefix(p, "!")
		pat := p
		if neg {
			pat = p[1:]
		}
		ok, err := path.Match(pat, alias)
		if err != nil {
			continue
		}
		if ok {
			if neg {
				return false
			}
			matched = true
		}
	}
	return matched
}

func splitDirective(line string) (string, string) {
	for i := 0; i < len(line); i++ {
		if line[i] == '=' || line[i] == ' ' || line[i] == '\t' {
			return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
		}
	}
	return line, ""
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
