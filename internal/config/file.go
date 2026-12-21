package config

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// mergeJSONFile overlays a JSON file onto a config struct. Only keys present
// in the file are overwritten. Callers overlay explicit flags afterwards so
// flags always win over the file. Secrets are read from the file only; the
// file is never written by HSSH.
func mergeJSONFile(path string, out any) error {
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
		"readonly": true, "max_upload_size": true, "rate_limit": true,
	}
	for k := range m {
		if !allowed[k] {
			return fmt.Errorf("config: %s: unknown key %q", path, k)
		}
	}

	if v, ok := m["host"]; ok {
		out.(*HostConfig).Host, _ = v.(string)
	}
	if v, ok := m["port"]; ok {
		if n, ok := v.(float64); ok {
			out.(*HostConfig).Port = int(n)
		}
	}
	if v, ok := m["shell"]; ok {
		out.(*HostConfig).Shell, _ = v.(string)
	}
	if v, ok := m["workdir"]; ok {
		out.(*HostConfig).WorkDir, _ = v.(string)
	}
	if v, ok := m["password"]; ok {
		out.(*HostConfig).Password, _ = v.(string)
	}
	if v, ok := m["token"]; ok {
		out.(*HostConfig).Token, _ = v.(string)
	}
	if v, ok := m["auth"]; ok {
		out.(*HostConfig).AuthMode = AuthMode(fmt.Sprint(v))
	}
	if v, ok := m["tls_cert"]; ok {
		out.(*HostConfig).TLSCert, _ = v.(string)
	}
	if v, ok := m["tls_key"]; ok {
		out.(*HostConfig).TLSKey, _ = v.(string)
	}
	if v, ok := m["max_sessions"]; ok {
		if n, ok := v.(float64); ok {
			out.(*HostConfig).MaxSessions = int(n)
		}
	}
	if v, ok := m["per_session_cwd"]; ok {
		out.(*HostConfig).PerSessionCwd, _ = v.(bool)
	}
	if v, ok := m["allow_resume"]; ok {
		out.(*HostConfig).AllowResume, _ = v.(bool)
	}
	if v, ok := m["allow_unauthenticated"]; ok {
		out.(*HostConfig).AllowUnauthenticated, _ = v.(bool)
	}
	if v, ok := m["output_buffer"]; ok {
		if n, err := ParseSize(fmt.Sprint(v)); err == nil {
			out.(*HostConfig).OutputBuffer = n
		} else {
			return fmt.Errorf("config: output_buffer: %w", err)
		}
	}
	if v, ok := m["max_frame_size"]; ok {
		if n, err := ParseSize(fmt.Sprint(v)); err == nil {
			out.(*HostConfig).MaxFrameSize = n
		} else {
			return fmt.Errorf("config: max_frame_size: %w", err)
		}
	}
	if v, ok := m["log_level"]; ok {
		out.(*HostConfig).LogLevel, _ = v.(string)
	}
	if v, ok := m["public"]; ok {
		out.(*HostConfig).Public, _ = v.(string)
	} else if v, ok := m["tunnel"]; ok {
		out.(*HostConfig).Public, _ = v.(string)
	}
	if v, ok := m["tunnel_token"]; ok {
		out.(*HostConfig).TunnelToken, _ = v.(string)
	} else if v, ok := m["public_token"]; ok {
		out.(*HostConfig).TunnelToken, _ = v.(string)
	}
	if v, ok := m["tcp_addr"]; ok {
		out.(*HostConfig).TCPAddr, _ = v.(string)
	}
	if v, ok := m["authorized_keys"]; ok {
		out.(*HostConfig).AuthorizedKeys, _ = v.(string)
	}
	if v, ok := m["host_key"]; ok {
		out.(*HostConfig).HostKeyFile, _ = v.(string)
	}
	if v, ok := m["audit_log"]; ok {
		out.(*HostConfig).AuditLog, _ = v.(string)
	}
	if v, ok := m["disable_exec"]; ok {
		out.(*HostConfig).DisableExec, _ = v.(bool)
	}
	if v, ok := m["disable_fileops"]; ok {
		out.(*HostConfig).DisableFileOps, _ = v.(bool)
	}
	if v, ok := m["disable_forward"]; ok {
		out.(*HostConfig).DisableForward, _ = v.(bool)
	}
	if v, ok := m["readonly"]; ok {
		out.(*HostConfig).ReadOnly, _ = v.(bool)
	}
	if v, ok := m["max_upload_size"]; ok {
		if n, err := ParseSize(fmt.Sprint(v)); err == nil {
			out.(*HostConfig).MaxUploadSize = int64(n)
		} else {
			return fmt.Errorf("config: max_upload_size: %w", err)
		}
	}
	if v, ok := m["rate_limit"]; ok {
		if n, ok := v.(float64); ok {
			out.(*HostConfig).RateLimitPerMin = int(n)
		}
	}
	for key, dst := range map[string]*time.Duration{
		"idle_timeout":    &out.(*HostConfig).IdleTimeout,
		"session_timeout": &out.(*HostConfig).SessionTimeout,
		"heartbeat":       &out.(*HostConfig).Heartbeat,
	} {
		if v, ok := m[key]; ok {
			d, err := ParseDuration(fmt.Sprint(v))
			if err != nil {
				return fmt.Errorf("config: %s: %w", key, err)
			}
			*dst = d
		}
	}
	return nil
}
