package recording

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRecorderAndVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.cast")
	rec, err := Open(path, 120, 40, "test session")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := rec.WriteEvent("o", []byte("hello world\r\n")); err != nil {
		t.Fatalf("WriteEvent o: %v", err)
	}
	if err := rec.WriteEvent("i", []byte("ls\r")); err != nil {
		t.Fatalf("WriteEvent i: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	res, err := Verify(path)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Header.Width != 120 || res.Header.Height != 40 || res.Header.Title != "test session" {
		t.Fatalf("unexpected header: %+v", res.Header)
	}
	if res.Events != 2 || len(res.SHA256) != 64 {
		t.Fatalf("unexpected verify result: %+v", res)
	}

	// Tamper with one byte and confirm verification fails.
	raw, _ := os.ReadFile(path)
	tampered := bytes.Replace(raw, []byte("hello"), []byte("jello"), 1)
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(path); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt after tampering, got %v", err)
	}
}
