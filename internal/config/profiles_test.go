package config

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestProfileStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	st, err := LoadProfiles(path)
	if err != nil {
		t.Fatalf("LoadProfiles: %v", err)
	}
	if err := st.Add(Profile{
		Name:                  "prod",
		URL:                   "https://prod.example:8443",
		IdentityFile:          "/home/u/.hssh/id_ed25519",
		StrictHostKeyChecking: "yes",
		Description:           "Production host",
	}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := st.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	reloaded, err := LoadProfiles(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	p, ok := reloaded.Get("prod")
	if !ok || p.URL != "https://prod.example:8443" || p.StrictHostKeyChecking != "yes" {
		t.Fatalf("unexpected profile: %+v ok=%v", p, ok)
	}
	if err := reloaded.Remove("prod"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := reloaded.Remove("prod"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("expected ErrProfileNotFound, got %v", err)
	}
}
