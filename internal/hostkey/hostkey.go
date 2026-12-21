// Package hostkey provides pure-Go Ed25519 host and user key management,
// SHA-256 fingerprints, authorized_keys verification, and known_hosts TOFU/strict
// checking using only the Go standard library.
package hostkey

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// KeyTypeEd25519 is the canonical HSSH public key type label.
	KeyTypeEd25519 = "hssh-ed25519"
)

var (
	ErrKeyMismatch   = errors.New("hostkey: remote host identity CHANGED (possible MITM attack)")
	ErrUnknownHost   = errors.New("hostkey: unknown host identity")
	ErrKeyRevoked    = errors.New("hostkey: host key is revoked")
	ErrInvalidKey    = errors.New("hostkey: invalid Ed25519 key")
	ErrInvalidFormat = errors.New("hostkey: invalid key line format")
)

// KeyPair holds an Ed25519 public/private keypair.
type KeyPair struct {
	Public  ed25519.PublicKey
	Private ed25519.PrivateKey
	Comment string
}

// Generate creates a fresh Ed25519 keypair using crypto/rand.
func Generate(comment string) (*KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &KeyPair{Public: pub, Private: priv, Comment: comment}, nil
}

// Fingerprint returns the canonical SHA-256 fingerprint ("SHA256:<base64>").
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// FormatPublicKey formats a public key as "<type> <base64> [comment]".
func FormatPublicKey(pub ed25519.PublicKey, comment string) string {
	b64 := base64.StdEncoding.EncodeToString(pub)
	if strings.TrimSpace(comment) == "" {
		return KeyTypeEd25519 + " " + b64
	}
	return KeyTypeEd25519 + " " + b64 + " " + strings.TrimSpace(comment)
}

// ParsePublicKey parses an "<type> <base64> [comment]" line.
func ParsePublicKey(line string) (ed25519.PublicKey, string, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return nil, "", ErrInvalidFormat
	}
	if fields[0] != KeyTypeEd25519 && fields[0] != "ssh-ed25519" {
		return nil, "", fmt.Errorf("%w: unsupported key type %q", ErrInvalidKey, fields[0])
	}
	raw, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, "", fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidKey, ed25519.PublicKeySize, len(raw))
	}
	comment := ""
	if len(fields) > 2 {
		comment = strings.Join(fields[2:], " ")
	}
	return ed25519.PublicKey(raw), comment, nil
}

// SavePair writes private key (0600 PKCS#8 PEM) and public key (0644) to disk.
func (kp *KeyPair) SavePair(privPath string) error {
	if err := os.MkdirAll(filepath.Dir(privPath), 0o700); err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(kp.Private)
	if err != nil {
		return err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		return err
	}
	pubLine := FormatPublicKey(kp.Public, kp.Comment) + "\n"
	return os.WriteFile(privPath+".pub", []byte(pubLine), 0o644)
}

// LoadPrivateKey loads a PKCS#8 PEM Ed25519 private key.
func LoadPrivateKey(privPath string) (*KeyPair, error) {
	raw, err := os.ReadFile(privPath)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, fmt.Errorf("%w: no PEM block in %s", ErrInvalidKey, privPath)
	}
	key, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: key in %s is not Ed25519", ErrInvalidKey, privPath)
	}
	pub := priv.Public().(ed25519.PublicKey)
	return &KeyPair{Public: pub, Private: priv}, nil
}

// LoadOrCreate loads an Ed25519 keypair from privPath or generates and saves one.
func LoadOrCreate(privPath, comment string) (*KeyPair, error) {
	kp, err := LoadPrivateKey(privPath)
	if err == nil {
		return kp, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	kp, err = Generate(comment)
	if err != nil {
		return nil, err
	}
	if err := kp.SavePair(privPath); err != nil {
		return nil, err
	}
	return kp, nil
}

// Sign signs a challenge nonce with the private key.
func Sign(priv ed25519.PrivateKey, nonce []byte) []byte {
	return ed25519.Sign(priv, nonce)
}

// Verify checks an Ed25519 signature over a challenge nonce.
func Verify(pub ed25519.PublicKey, nonce, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, nonce, sig)
}

// LoadAuthorizedKeys reads authorized Ed25519 public keys from a file.
// Blank lines and lines starting with '#' are ignored.
func LoadAuthorizedKeys(path string) ([]ed25519.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var keys []ed25519.PublicKey
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pub, _, err := ParsePublicKey(line)
		if err != nil {
			continue
		}
		keys = append(keys, pub)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return keys, nil
}

// IsAuthorized reports whether pub matches any key in authorized.
func IsAuthorized(pub ed25519.PublicKey, authorized []ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	for _, k := range authorized {
		if k.Equal(pub) {
			return true
		}
	}
	return false
}

// CheckPolicy controls how unknown host keys are handled.
type CheckPolicy string

const (
	PolicyStrict    CheckPolicy = "yes"
	PolicyAcceptNew CheckPolicy = "accept-new"
	PolicyOff       CheckPolicy = "no"
)

// ParsePolicy converts a StrictHostKeyChecking string into a CheckPolicy.
// Empty defaults to PolicyAcceptNew; unknown values fail closed with an error.
func ParsePolicy(s string) (CheckPolicy, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "accept-new", "tofu":
		return PolicyAcceptNew, nil
	case "yes", "true", "strict":
		return PolicyStrict, nil
	case "no", "false", "off":
		return PolicyOff, nil
	default:
		return "", fmt.Errorf("hostkey: invalid StrictHostKeyChecking policy %q (use yes, accept-new, or no)", s)
	}
}

// KnownHosts stores trusted server fingerprints (and optional @revoked entries).
type KnownHosts struct {
	Path string
}

// KnownHostEntry represents one line in known_hosts.
type KnownHostEntry struct {
	Host        string
	Fingerprint string
	Revoked     bool
}

// Check validates host's fingerprint against known_hosts according to policy.
func (kh *KnownHosts) Check(host, fp string, policy CheckPolicy) error {
	if policy == PolicyOff {
		return nil
	}
	if fp == "" {
		return ErrUnknownHost
	}
	entries, err := kh.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	host = strings.ToLower(strings.TrimSpace(host))
	var matched bool
	for _, e := range entries {
		if e.Host != host {
			continue
		}
		if e.Revoked && e.Fingerprint == fp {
			return fmt.Errorf("%w: %s (%s)", ErrKeyRevoked, host, fp)
		}
		if !e.Revoked {
			if e.Fingerprint == fp {
				matched = true
			} else {
				return fmt.Errorf("%w: host=%s expected=%s got=%s", ErrKeyMismatch, host, e.Fingerprint, fp)
			}
		}
	}
	if matched {
		return nil
	}
	if policy == PolicyAcceptNew {
		return kh.Trust(host, fp)
	}
	return fmt.Errorf("%w: %s (%s)", ErrUnknownHost, host, fp)
}

// Load parses known_hosts entries.
func (kh *KnownHosts) Load() ([]KnownHostEntry, error) {
	f, err := os.Open(kh.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []KnownHostEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "@revoked" {
			out = append(out, KnownHostEntry{
				Host:        strings.ToLower(fields[1]),
				Fingerprint: fields[2],
				Revoked:     true,
			})
			continue
		}
		if len(fields) >= 2 {
			out = append(out, KnownHostEntry{
				Host:        strings.ToLower(fields[0]),
				Fingerprint: fields[1],
			})
		}
	}
	return out, sc.Err()
}

// Trust appends a trusted host fingerprint entry (0600 file).
func (kh *KnownHosts) Trust(host, fp string) error {
	host = strings.ToLower(strings.TrimSpace(host))
	fp = strings.TrimSpace(fp)
	if host == "" || fp == "" || strings.ContainsAny(host, " \t\r\n") || strings.ContainsAny(fp, " \t\r\n") {
		return ErrInvalidFormat
	}
	if err := os.MkdirAll(filepath.Dir(kh.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(kh.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "%s %s\n", host, fp)
	return err
}

// Revoke marks a host fingerprint as revoked in known_hosts.
func (kh *KnownHosts) Revoke(host, fp string) error {
	host = strings.ToLower(strings.TrimSpace(host))
	fp = strings.TrimSpace(fp)
	if host == "" || fp == "" || strings.ContainsAny(host, " \t\r\n") || strings.ContainsAny(fp, " \t\r\n") {
		return ErrInvalidFormat
	}
	if err := os.MkdirAll(filepath.Dir(kh.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(kh.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "@revoked %s %s\n", host, fp)
	return err
}

// Remove deletes all entries (trusted and revoked) for host and returns how
// many entries were removed. Rewrites known_hosts atomically with mode 0600.
func (kh *KnownHosts) Remove(host string) (int, error) {
	entries, err := kh.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	host = strings.ToLower(strings.TrimSpace(host))
	var kept []KnownHostEntry
	removed := 0
	for _, e := range entries {
		if e.Host == host {
			removed++
			continue
		}
		kept = append(kept, e)
	}
	if removed == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(filepath.Dir(kh.Path), 0o700); err != nil {
		return 0, err
	}
	var b strings.Builder
	for _, e := range kept {
		if e.Revoked {
			fmt.Fprintf(&b, "@revoked %s %s\n", e.Host, e.Fingerprint)
		} else {
			fmt.Fprintf(&b, "%s %s\n", e.Host, e.Fingerprint)
		}
	}
	tmp := kh.Path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, kh.Path); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	return removed, nil
}

func hsshBaseDir() string {
	if d := os.Getenv("HSSH_DIR"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".hssh")
}

// DefaultKeyPath returns ~/.hssh/id_ed25519 (respecting HSSH_DIR).
func DefaultKeyPath() string {
	base := hsshBaseDir()
	if base == "" {
		return "id_ed25519"
	}
	return filepath.Join(base, "id_ed25519")
}

// DefaultHostKeyPath returns ~/.hssh/host_ed25519_key (respecting HSSH_DIR).
func DefaultHostKeyPath() string {
	base := hsshBaseDir()
	if base == "" {
		return "host_ed25519_key"
	}
	return filepath.Join(base, "host_ed25519_key")
}

// DefaultAuthorizedKeysPath returns ~/.hssh/authorized_keys (respecting HSSH_DIR).
func DefaultAuthorizedKeysPath() string {
	base := hsshBaseDir()
	if base == "" {
		return "authorized_keys"
	}
	return filepath.Join(base, "authorized_keys")
}

// DefaultKnownHostsPath returns ~/.hssh/known_hosts (respecting HSSH_DIR).
func DefaultKnownHostsPath() string {
	base := hsshBaseDir()
	if base == "" {
		return "known_hosts"
	}
	return filepath.Join(base, "known_hosts")
}
