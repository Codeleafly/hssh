package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Profile stores a named connection favorite in ~/.hssh/profiles.json.
// Passwords and tokens are intentionally never persisted.
type Profile struct {
	Name                  string `json:"name"`
	URL                   string `json:"url"`
	CAFile                string `json:"ca_file,omitempty"`
	IdentityFile          string `json:"identity_file,omitempty"`
	Cwd                   string `json:"cwd,omitempty"`
	Term                  string `json:"term,omitempty"`
	StrictHostKeyChecking string `json:"strict_host_key_checking,omitempty"`
	Description           string `json:"description,omitempty"`
}

// ProfilesPath returns ~/.hssh/profiles.json (respecting HSSH_DIR).
func ProfilesPath() string {
	return filepath.Join(HSSHDir(), "profiles.json")
}

// ProfileStore manages saved connection profiles on disk.
type ProfileStore struct {
	Path     string
	Profiles map[string]Profile
}

// ErrProfileNotFound is returned when a requested profile does not exist.
var ErrProfileNotFound = errors.New("config: profile not found")

// LoadProfiles reads profiles from path (returns empty store if missing).
func LoadProfiles(path string) (*ProfileStore, error) {
	if path == "" {
		path = ProfilesPath()
	}
	st := &ProfileStore{
		Path:     path,
		Profiles: make(map[string]Profile),
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return st, nil
	}
	var list []Profile
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	for _, p := range list {
		if p.Name != "" {
			st.Profiles[p.Name] = p
		}
	}
	return st, nil
}

// Save writes profiles atomically with 0600 permissions.
func (s *ProfileStore) Save() error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	list := s.List()
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.Path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Add validates and saves a profile.
func (s *ProfileStore) Add(p Profile) error {
	p.Name = strings.TrimSpace(p.Name)
	p.URL = strings.TrimSpace(p.URL)
	if p.Name == "" {
		return errors.New("config: profile name is required")
	}
	if p.URL == "" {
		return errors.New("config: profile URL is required")
	}
	s.Profiles[p.Name] = p
	return nil
}

// Remove deletes a profile by name.
func (s *ProfileStore) Remove(name string) error {
	if _, ok := s.Profiles[name]; !ok {
		return ErrProfileNotFound
	}
	delete(s.Profiles, name)
	return nil
}

// Get retrieves a profile by name.
func (s *ProfileStore) Get(name string) (Profile, bool) {
	p, ok := s.Profiles[name]
	return p, ok
}

// List returns all profiles sorted by name.
func (s *ProfileStore) List() []Profile {
	out := make([]Profile, 0, len(s.Profiles))
	for _, p := range s.Profiles {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
