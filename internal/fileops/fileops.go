// Package fileops implements root-confined, path-traversal-safe SFTP-like
// remote file operations and chunked SHA-256-verified transfers using only the
// Go standard library.
package fileops

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hssh/hssh/internal/protocol"
)

const (
	// DefaultChunkSize is the streaming chunk size for file transfers.
	DefaultChunkSize = 64 << 10 // 64 KiB
	// DefaultMaxFileBytes caps a single upload/download to prevent exhaustion.
	DefaultMaxFileBytes = 512 << 20 // 512 MiB
)

var (
	ErrPathEscape = errors.New("fileops: path escapes authorized root")
	ErrTooLarge   = errors.New("fileops: file exceeds maximum allowed size")
)

// Store executes file operations strictly within Root.
type Store struct {
	Root         string
	MaxFileBytes int64
}

// NewStore builds a Store rooted at root (defaults to current working dir).
func NewStore(root string) (*Store, error) {
	if root == "" {
		var err error
		root, err = os.Getwd()
		if err != nil {
			return nil, err
		}
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err == nil {
		abs = real
	}
	return &Store{
		Root:         abs,
		MaxFileBytes: DefaultMaxFileBytes,
	}, nil
}

// Resolve maps a user-supplied path into an absolute path strictly inside
// s.Root, rejecting absolute escapes, ".." traversal, and symlink escapes.
func (s *Store) Resolve(p string) (string, error) {
	cleanRoot := filepath.Clean(s.Root)
	var candidate string
	if p == "" || p == "." {
		candidate = cleanRoot
	} else if filepath.IsAbs(p) {
		candidate = filepath.Clean(p)
	} else {
		candidate = filepath.Clean(filepath.Join(cleanRoot, p))
	}

	if !isWithin(cleanRoot, candidate) {
		return "", ErrPathEscape
	}

	// Verify symlink resolution on existing path or deepest existing ancestor.
	check := candidate
	for {
		real, err := filepath.EvalSymlinks(check)
		if err == nil {
			if !isWithin(cleanRoot, real) {
				return "", ErrPathEscape
			}
			break
		}
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("%w: %v", ErrPathEscape, err)
		}
		parent := filepath.Dir(check)
		if parent == check {
			break
		}
		check = parent
	}
	return candidate, nil
}

func isWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (s *Store) relDisplay(abs string) string {
	rel, err := filepath.Rel(s.Root, abs)
	if err != nil || rel == "." {
		return "."
	}
	return filepath.ToSlash(rel)
}

func toEntry(displayPath string, fi os.FileInfo) protocol.FileEntry {
	return protocol.FileEntry{
		Name:    fi.Name(),
		Path:    displayPath,
		IsDir:   fi.IsDir(),
		Size:    fi.Size(),
		Mode:    uint32(fi.Mode().Perm()),
		ModTime: fi.ModTime().Unix(),
	}
}

// List lists entries in a directory under s.Root.
func (s *Store) List(p string) ([]protocol.FileEntry, error) {
	abs, err := s.Resolve(p)
	if err != nil {
		return nil, err
	}
	items, err := os.ReadDir(abs)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.FileEntry, 0, len(items))
	for _, it := range items {
		fi, err := it.Info()
		if err != nil {
			continue
		}
		entryPath := s.relDisplay(filepath.Join(abs, it.Name()))
		out = append(out, toEntry(entryPath, fi))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// Stat returns metadata for a file or directory under s.Root.
func (s *Store) Stat(p string) (*protocol.FileEntry, error) {
	abs, err := s.Resolve(p)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	e := toEntry(s.relDisplay(abs), fi)
	return &e, nil
}

// Mkdir creates a directory (including parents) under s.Root.
func (s *Store) Mkdir(p string) error {
	abs, err := s.Resolve(p)
	if err != nil {
		return err
	}
	return os.MkdirAll(abs, 0o755)
}

// Remove deletes a file or empty/recursive directory under s.Root.
// Refuses to delete s.Root itself.
func (s *Store) Remove(p string) error {
	abs, err := s.Resolve(p)
	if err != nil {
		return err
	}
	if filepath.Clean(abs) == filepath.Clean(s.Root) {
		return errors.New("fileops: refusing to remove root directory")
	}
	return os.RemoveAll(abs)
}

// Rename moves/renames a file or directory within s.Root.
func (s *Store) Rename(src, dst string) error {
	srcAbs, err := s.Resolve(src)
	if err != nil {
		return err
	}
	dstAbs, err := s.Resolve(dst)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dstAbs), 0o755); err != nil {
		return err
	}
	return os.Rename(srcAbs, dstAbs)
}

// WalkDir recursively lists files and directories under root, returning
// relative slash-separated paths sorted deterministically. Symlinks are skipped
// to prevent traversal outside root.
func WalkDir(root string) ([]protocol.FileEntry, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	var out []protocol.FileEntry
	err = filepath.WalkDir(absRoot, func(path string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, toEntry(filepath.ToSlash(rel), fi))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Path < out[j].Path
	})
	return out, nil
}

// FileSHA256 computes the hex SHA-256 digest of a file.
func FileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// CreateTempForUpload opens a secure temp file in dst's directory so final
// commit can atomically rename it into place.
func (s *Store) CreateTempForUpload(dst string) (finalAbs string, f *os.File, err error) {
	finalAbs, err = s.Resolve(dst)
	if err != nil {
		return "", nil, err
	}
	dir := filepath.Dir(finalAbs)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", nil, err
	}
	tmp, err := os.CreateTemp(dir, ".hssh-upload-*")
	if err != nil {
		return "", nil, err
	}
	return finalAbs, tmp, nil
}

// CommitTemp verifies optional SHA-256, applies file permissions, and
// atomically replaces finalAbs.
func CommitTemp(tmpPath, finalAbs, wantSHA256 string, mode uint32) (string, error) {
	gotSHA, _, err := FileSHA256(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if wantSHA256 != "" && !strings.EqualFold(gotSHA, wantSHA256) {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("fileops: SHA-256 mismatch (want %s, got %s)", wantSHA256, gotSHA)
	}
	if mode != 0 {
		_ = os.Chmod(tmpPath, os.FileMode(mode)&0o777)
	}
	if err := os.Rename(tmpPath, finalAbs); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return gotSHA, nil
}
