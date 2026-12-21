// Package recording writes timestamped JSON-lines session recordings compatible
// with asciinema v2, with a trailing SHA-256 integrity footer for verification
// via `hssh replay-verify`.
package recording

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Header is the asciinema v2 compatible first line of a recording file.
type Header struct {
	Version   int               `json:"version"`
	Width     int               `json:"width"`
	Height    int               `json:"height"`
	Timestamp int64             `json:"timestamp"`
	Title     string            `json:"title,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
}

// Footer is the optional trailing SHA-256 integrity line written on Close.
type Footer struct {
	Type   string `json:"hssh_integrity"`
	Events int    `json:"events"`
	SHA256 string `json:"sha256"`
}

// ErrCorrupt is returned when a recording fails integrity verification.
var ErrCorrupt = errors.New("recording: integrity verification failed")

// Recorder writes timestamped terminal output/input events to disk.
type Recorder struct {
	mu      sync.Mutex
	f       *os.File
	started time.Time
	hasher  hash.Hash
	events  int
	closed  bool
	path    string
}

// Open creates a new recording file (0600) and writes its header line.
func Open(path string, cols, rows int, title string) (*Recorder, error) {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	hdr := Header{
		Version:   2,
		Width:     cols,
		Height:    rows,
		Timestamp: now.Unix(),
		Title:     title,
	}
	line, err := json.Marshal(hdr)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	line = append(line, '\n')
	h := sha256.New()
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return nil, err
	}
	_, _ = h.Write(line)

	return &Recorder{
		f:       f,
		started: now,
		hasher:  h,
		path:    path,
	}, nil
}

// WriteEvent appends a single asciinema v2 event ([elapsed_sec, kind, data]).
// kind is typically "o" (output) or "i" (input).
func (r *Recorder) WriteEvent(kind string, data []byte) error {
	if r == nil || len(data) == 0 {
		return nil
	}
	if kind != "o" && kind != "i" {
		kind = "o"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	elapsed := time.Since(r.started).Seconds()
	line, err := json.Marshal([]any{elapsed, kind, string(data)})
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err := r.f.Write(line); err != nil {
		return err
	}
	_, _ = r.hasher.Write(line)
	r.events++
	return nil
}

// Close appends the SHA-256 integrity footer and closes the file.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	footer := Footer{
		Type:   "sha256",
		Events: r.events,
		SHA256: hex.EncodeToString(r.hasher.Sum(nil)),
	}
	line, err := json.Marshal(footer)
	if err == nil {
		_, _ = r.f.Write(append(line, '\n'))
	}
	return r.f.Close()
}

// VerifyResult summarizes a verified recording file.
type VerifyResult struct {
	Header Header
	Events int
	SHA256 string
}

// Verify validates a recording's JSON-lines structure and SHA-256 integrity footer.
func Verify(path string) (VerifyResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return VerifyResult{}, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	// Allow long terminal output lines (up to 4 MiB).
	sc.Buffer(make([]byte, 64<<10), 4<<20)

	var res VerifyResult
	h := sha256.New()
	lineNum := 0
	var footer *Footer

	for sc.Scan() {
		raw := sc.Bytes()
		if len(raw) == 0 {
			continue
		}
		lineNum++
		if lineNum == 1 {
			if err := json.Unmarshal(raw, &res.Header); err != nil || res.Header.Version != 2 {
				return res, fmt.Errorf("%w: invalid asciinema v2 header", ErrCorrupt)
			}
			_, _ = h.Write(raw)
			_, _ = h.Write([]byte{'\n'})
			continue
		}
		if footer != nil {
			return res, fmt.Errorf("%w: unexpected trailing data after integrity footer", ErrCorrupt)
		}
		// Detect footer object vs event array.
		if raw[0] == '{' {
			var ft Footer
			if err := json.Unmarshal(raw, &ft); err != nil || ft.Type != "sha256" {
				return res, fmt.Errorf("%w: invalid footer on line %d", ErrCorrupt, lineNum)
			}
			footer = &ft
			continue
		}
		var ev []json.RawMessage
		if err := json.Unmarshal(raw, &ev); err != nil || len(ev) != 3 {
			return res, fmt.Errorf("%w: invalid event on line %d", ErrCorrupt, lineNum)
		}
		_, _ = h.Write(raw)
		_, _ = h.Write([]byte{'\n'})
		res.Events++
	}
	if err := sc.Err(); err != nil {
		return res, err
	}
	if lineNum == 0 {
		return res, fmt.Errorf("%w: empty recording", ErrCorrupt)
	}
	if footer == nil {
		return res, fmt.Errorf("%w: missing integrity footer", ErrCorrupt)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if footer.Events != res.Events {
		return res, fmt.Errorf("%w: event count mismatch (footer=%d actual=%d)", ErrCorrupt, footer.Events, res.Events)
	}
	if footer.SHA256 != gotSHA {
		return res, fmt.Errorf("%w: sha256 mismatch (footer=%s actual=%s)", ErrCorrupt, footer.SHA256, gotSHA)
	}
	res.SHA256 = gotSHA
	return res, nil
}
