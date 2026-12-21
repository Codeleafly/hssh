// Package audit writes append-only, hash-chained tamper-evident JSON-lines
// audit records [SERVER-008] using only the Go standard library.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event represents one auditable security or administrative event.
type Event struct {
	Timestamp string            `json:"ts"`
	Action    string            `json:"action"`
	Actor     string            `json:"actor,omitempty"`
	Target    string            `json:"target,omitempty"`
	OK        bool              `json:"ok"`
	Meta      map[string]string `json:"meta,omitempty"`
	PrevHash  string            `json:"prev_hash"`
	Hash      string            `json:"hash"`
}

// Logger appends hash-chained events to a file.
type Logger struct {
	mu   sync.Mutex
	path string
	last string
}

// Open opens or initializes a tamper-evident audit log at path.
func Open(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	l := &Logger{path: path, last: "genesis"}
	if f, err := os.Open(path); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), maxAuditLineBytes)
		for sc.Scan() {
			var ev Event
			if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.Hash != "" {
				l.last = ev.Hash
			}
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("audit: scan %s: %w", path, err)
		}
	}
	return l, nil
}

const maxAuditLineBytes = 4 << 20 // 4 MiB

func computeHash(ev Event) string {
	ev.Hash = ""
	raw, _ := json.Marshal(ev)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Record appends ev linked cryptographically to the previous event hash.
func (l *Logger) Record(ev Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	ev.PrevHash = l.last
	ev.Hash = computeHash(ev)

	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	l.last = ev.Hash
	return nil
}

// ErrTampered is returned when any audit log record hash or link fails validation.
var ErrTampered = errors.New("audit: hash chain verification failed")

// VerifyChain validates the entire hash chain of the audit log file at path.
func VerifyChain(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	prev := "genesis"
	count := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), maxAuditLineBytes)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return count, fmt.Errorf("%w: line %d invalid JSON", ErrTampered, count+1)
		}
		if ev.PrevHash != prev {
			return count, fmt.Errorf("%w: line %d prev_hash mismatch", ErrTampered, count+1)
		}
		if want := computeHash(ev); ev.Hash != want {
			return count, fmt.Errorf("%w: line %d hash mismatch", ErrTampered, count+1)
		}
		prev = ev.Hash
		count++
	}
	return count, sc.Err()
}
