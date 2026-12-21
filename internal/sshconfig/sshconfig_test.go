package sshconfig

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAndResolveAliases(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config")
	content := `
Host prod
  HostName prod.example.com
  Port 9443
  TLS yes
  IdentityFile ~/keys/prod_ed25519
  LocalForward 8081:127.0.0.1:8080
  StrictHostKeyChecking yes

Host *.example.com !internal.example.com
  Port 8443
  TLS yes
  Term xterm-256color

Host *
  Port 8080
  Term xterm
`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	u, e := cfg.ResolveTarget("prod")
	if u != "https://prod.example.com:9443" {
		t.Fatalf("prod url = %q", u)
	}
	if e.StrictHostKeyChecking != "yes" || len(e.LocalForwards) != 1 {
		t.Fatalf("unexpected prod entry: %+v", e)
	}
	if e.Term != "xterm" {
		t.Fatalf("wildcard fallback term = %q, want xterm", e.Term)
	}

	_, web := cfg.ResolveTarget("web.example.com")
	if web.Port != 8443 || !web.TLS {
		t.Fatalf("wildcard example entry = %+v", web)
	}
	_, internal := cfg.ResolveTarget("internal.example.com")
	if internal.Port != 8080 {
		t.Fatalf("negated pattern should fall through to *, got port %d", internal.Port)
	}
}
