package fileops

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"

	"github.com/hssh/hssh/internal/protocol"
)

// DefaultBlockSize is the block size for delta synchronization [FILE-002].
const DefaultBlockSize = 16 << 10 // 16 KiB

// BlockSig identifies one fixed-size block of a destination file.
type BlockSig struct {
	Index  int    `json:"index"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
}

// DeltaOp describes either reusing an existing destination block or writing
// literal new bytes.
type DeltaOp struct {
	CopyIndex int    `json:"copy_index"` // >= 0 means copy block from basis
	Data      []byte `json:"data,omitempty"`
}

// DeltaPlan is a compact delta instruction list plus the expected final digest.
type DeltaPlan struct {
	BlockSize int       `json:"block_size"`
	Ops       []DeltaOp `json:"ops"`
	SHA256    string    `json:"sha256"`
}

// ComputeSignatures hashes fixed-size blocks of r.
func ComputeSignatures(r io.Reader, blockSize int) ([]BlockSig, error) {
	if blockSize <= 0 {
		blockSize = DefaultBlockSize
	}
	var out []BlockSig
	buf := make([]byte, blockSize)
	idx := 0
	for {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			sum := sha256.Sum256(buf[:n])
			out = append(out, BlockSig{
				Index:  idx,
				Size:   n,
				SHA256: hex.EncodeToString(sum[:]),
			})
			idx++
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// ComputeDelta builds a DeltaPlan turning basis signatures into src bytes.
func ComputeDelta(src []byte, basis []BlockSig, blockSize int) DeltaPlan {
	if blockSize <= 0 {
		blockSize = DefaultBlockSize
	}
	byHash := make(map[string]BlockSig, len(basis))
	for _, b := range basis {
		byHash[b.SHA256] = b
	}
	totalSum := sha256.Sum256(src)
	plan := DeltaPlan{
		BlockSize: blockSize,
		SHA256:    hex.EncodeToString(totalSum[:]),
	}
	for off := 0; off < len(src); off += blockSize {
		end := off + blockSize
		if end > len(src) {
			end = len(src)
		}
		chunk := src[off:end]
		sum := sha256.Sum256(chunk)
		hs := hex.EncodeToString(sum[:])
		if sig, ok := byHash[hs]; ok && sig.Index >= 0 && sig.Size == len(chunk) {
			plan.Ops = append(plan.Ops, DeltaOp{CopyIndex: sig.Index})
		} else {
			cp := make([]byte, len(chunk))
			copy(cp, chunk)
			plan.Ops = append(plan.Ops, DeltaOp{CopyIndex: -1, Data: cp})
		}
	}
	return plan
}

// ApplyDelta reconstructs target bytes from basis and plan and verifies the
// final SHA-256 digest, enforcing DefaultMaxFileBytes to prevent amplification DoS.
func ApplyDelta(basis []byte, plan DeltaPlan) ([]byte, error) {
	return ApplyDeltaLimit(basis, plan, DefaultMaxFileBytes)
}

// ApplyDeltaLimit reconstructs target bytes from basis and plan with an explicit
// maximum output size cap and verifies the final SHA-256 digest.
func ApplyDeltaLimit(basis []byte, plan DeltaPlan, maxBytes int64) ([]byte, error) {
	bs := plan.BlockSize
	if bs <= 0 {
		bs = DefaultBlockSize
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileBytes
	}
	var out []byte
	for _, op := range plan.Ops {
		if op.CopyIndex >= 0 {
			start := int64(op.CopyIndex) * int64(bs)
			if start < 0 || start >= int64(len(basis)) {
				return nil, errors.New("fileops: delta copy index out of range")
			}
			end := start + int64(bs)
			if end > int64(len(basis)) {
				end = int64(len(basis))
			}
			chunkLen := end - start
			if int64(len(out))+chunkLen > maxBytes {
				return nil, ErrTooLarge
			}
			out = append(out, basis[start:end]...)
		} else {
			if int64(len(out))+int64(len(op.Data)) > maxBytes {
				return nil, ErrTooLarge
			}
			out = append(out, op.Data...)
		}
	}
	sum := sha256.Sum256(out)
	if plan.SHA256 != "" && hex.EncodeToString(sum[:]) != plan.SHA256 {
		return nil, errors.New("fileops: reconstructed delta SHA-256 mismatch")
	}
	return out, nil
}

// WalkDir returns a sorted recursive manifest of files/dirs under p within s.Root.
func (s *Store) WalkDir(p string) ([]protocol.FileEntry, error) {
	rootAbs, err := s.Resolve(p)
	if err != nil {
		return nil, err
	}
	var out []protocol.FileEntry
	err = filepath.WalkDir(rootAbs, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil // never follow symlinks during recursive walk
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		out = append(out, toEntry(s.relDisplay(path), fi))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}
