package config

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"time"
)

// mergeJSONFile overlays a JSON file onto a HostConfig. Only keys present in
// the file are overwritten, and type mismatches return explicit errors.
// Callers overlay explicit flags afterwards so flags always win over the file.
// Secrets are read from the file only; the file is never written by HSSH.
func mergeJSONFile(path string, out *HostConfig) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	// Decode into a generic map first so unknown keys (typos) are reported
	// instead of silently ignored.
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("config: %s is not valid JSON: %w", path, err)
	}
	allowed := map[string]bool{
		"host": true, "port": true, "shell": true, "workdir": true,
		"password": true, "token": true, "auth": true,
		"tls_cert": true, "tls_key": true,
		"max_sessions": true, "per_session_cwd": true,
		"allow_resume": true, "allow_unauthenticated": true,
		"output_buffer": true, "max_frame_size": true, "log_level": true,
		"idle_timeout": true, "session_timeout": true, "heartbeat": true,
		"public": true, "tunnel": true,
		"tunnel_token": true, "public_token": true,
		"tcp_addr": true,
		"authorized_keys": true, "host_key": true, "audit_log": true,
		"disable_exec": true, "disable_fileops": true, "disable_forward": true,
		"readonly": true, "enable_metrics": true,
		"max_upload_size": true, "rate_limit": true,
	}
	for k := range m {
		if !allowed[k] {
			return fmt.Errorf("config: %s: unknown key %q", path, k)
		}
	}

	setString := func(key string, dst *string) error {
		v, ok := m[key]
		if !ok {
			return nil
		}
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("config: %s: %q must be a string, got %T", path, key, v)
		}
		*dst = s
		return nil
	}
	setBool := func(key string, dst *bool) error {
		v, ok := m[key]
		if !ok {
			return nil
		}
		b, ok := v.(bool)
		if !ok {
			return fmt.Errorf("config: %s: %q must be a boolean, got %T", path, key, v)
		}
		*dst = b
		return nil
	}
	setInt := func(key string, dst *int) error {
		v, ok := m[key]
		if !ok {
			return nil
		}
		f, ok := v.(float64)
		if !ok || math.Trunc(f) != f {
			return fmt.Errorf("config: %s: %q must be an integer, got %T", path, key, v)
		}
		*dst = int(f)
		return nil
	}
	parseSizeVal := func(key string) (int, bool, error) {
		v, ok := m[key]
		if !ok {
			return 0, false, nil
		}
		switch t := v.(type) {
		case string:
			n, err := ParseSize(t)
			if err != nil {
				return 0, false, fmt.Errorf("config: %s: %w", key, err)
			}
			return n, true, nil
		case float64:
			if math.Trunc(t) != t || t < 0 {
				return 0, false, fmt.Errorf("config: %s: %q must be a non-negative integer or size string", path, key)
			}
			return int(t), true, nil
		default:
			return 0, false, fmt.Errorf("config: %s: %q must be a size string or number, got %T", path, key, v)
		}
	}

	if err := setString("host", &out.Host); err != nil {
		return err
	}
	if err := setInt("port", &out.Port); err != nil {
		return err
	}
	if err := setString("shell", &out.Shell); err != nil {
		return err
	}
	if err := setString("workdir", &out.WorkDir); err != nil {
		return err
	}
	if err := setString("password", &out.Password); err != nil {
		return err
	}
	if err := setString("token", &out.Token); err != nil {
		return err
	}
	if _, ok := m["auth"]; ok {
		var authStr string
		if err := setString("auth", &authStr); err != nil {
			return err
		}
		out.AuthMode = AuthMode(authStr)
	}
	if err := setString("tls_cert", &out.TLSCert); err != nil {
		return err
	}
	if err := setString("tls_key", &out.TLSKey); err != nil {
		return err
	}
	if err := setInt("max_sessions", &out.MaxSessions); err != nil {
		return err
	}
	if err := setBool("per_session_cwd", &out.PerSessionCwd); err != nil {
		return err
	}
	if err := setBool("allow_resume", &out.AllowResume); err != nil {
		return err
	}
	if err := setBool("allow_unauthenticated", &out.AllowUnauthenticated); err != nil {
		return err
	}
	if n, ok, err := parseSizeVal("output_buffer"); err != nil {
		return err
	} else if ok {
		out.OutputBuffer = n
	}
	if n, ok, err := parseSizeVal("max_frame_size"); err != nil {
		return err
	} else if ok {
		out.MaxFrameSize = n
	}
	if err := setString("log_level", &out.LogLevel); err != nil {
		return err
	}
	if _, ok := m["public"]; ok {
		if err := setString("public", &out.Public); err != nil {
			return err
		}
	} else if _, ok := m["tunnel"]; ok {
		if err := setString("tunnel", &out.Public); err != nil {
			return err
		}
	}
	if _, ok := m["tunnel_token"]; ok {
		if err := setString("tunnel_token", &out.TunnelToken); err != nil {
			return err
		}
	} else if _, ok := m["public_token"]; ok {
		if err := setString("public_token", &out.TunnelToken); err != nil {
			return err
		}
	}
	if err := setString("tcp_addr", &out.TCPAddr); err != nil {
		return err
	}
	if err := setString("authorized_keys", &out.AuthorizedKeys); err != nil {
		return err
	}
	if err := setString("host_key", &out.HostKeyFile); err != nil {
		return err
	}
	if err := setString("audit_log", &out.AuditLog); err != nil {
		return err
	}
	if err := setBool("disable_exec", &out.DisableExec); err != nil {
		return err
	}
	if err := setBool("disable_fileops", &out.DisableFileOps); err != nil {
		return err
	}
	if err := setBool("disable_forward", &out.DisableForward); err != nil {
		return err
	}
	if err := setBool("readonly", &out.ReadOnly); err != nil {
		return err
	}
	if err := setBool("enable_metrics", &out.EnableMetrics); err != nil {
		return err
	}
	if n, ok, err := parseSizeVal("max_upload_size"); err != nil {
		return err
	} else if ok {
		out.MaxUploadSize = int64(n)
	}
	if err := setInt("rate_limit", &out.RateLimitPerMin); err != nil {
		return err
	}
	for key, dst := range map[string]*time.Duration{
		"idle_timeout":    &out.IdleTimeout,
		"session_timeout": &out.SessionTimeout,
		"heartbeat":       &out.Heartbeat,
	} {
		v, ok := m[key]
		if !ok {
			continue
		}
		var rawDur string
		switch t := v.(type) {
		case string:
			rawDur = t
		case float64:
			if math.Trunc(t) != t || t < 0 {
				return fmt.Errorf("config: %s: %q must be a duration string or non-negative integer", path, key)
			}
			rawDur = fmt.Sprintf("%.0f", t)
		default:
			return fmt.Errorf("config: %s: %q must be a duration string or number, got %T", path, key, v)
		}
		d, err := ParseDuration(rawDur)
		if err != nil {
			return fmt.Errorf("config: %s: %w", key, err)
		}
		*dst = d
	}
	return nil
}
