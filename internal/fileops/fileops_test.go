package fileops

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreConfinesPathsAndCRUDOps(t *testing.T) {
	root := t.TempDir()
	st, err := NewStore(root)
	if err != nil {
		t.Fatal(err)
	}

	// Path traversal attempts must be refused.
	for _, bad := range []string{"../etc/passwd", "/etc/passwd", "sub/../../outside"} {
		if _, err := st.Resolve(bad); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("Resolve(%q) = %v, want ErrPathEscape", bad, err)
		}
	}

	// Symlink escape must be refused.
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)
	_ = os.Symlink(outside, filepath.Join(root, "escape"))
	if _, err := st.Resolve("escape"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("symlink escape = %v, want ErrPathEscape", err)
	}

	if err := st.Mkdir("a/b"); err != nil {
		t.Fatal(err)
	}
	finalAbs, tmp, err := st.CreateTempForUpload("a/b/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = tmp.WriteString("hello hssh")
	_ = tmp.Close()
	sha, err := CommitTemp(tmp.Name(), finalAbs, "", 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if len(sha) != 64 {
		t.Fatalf("bad sha256: %q", sha)
	}

	entries, err := st.List("a/b")
	if err != nil || len(entries) != 1 || entries[0].Name != "hello.txt" {
		t.Fatalf("list = %+v, err=%v", entries, err)
	}
	if err := st.Rename("a/b/hello.txt", "a/moved.txt"); err != nil {
		t.Fatal(err)
	}
	if stat, err := st.Stat("a/moved.txt"); err != nil || stat.Size != 10 {
		t.Fatalf("stat = %+v, err=%v", stat, err)
	}
	if err := st.Remove("a/moved.txt"); err != nil {
		t.Fatal(err)
	}
	if err := st.Remove("."); err == nil {
		t.Fatal("refusing to remove root directory should fail")
	}
}

func TestWalkDirSkipsSymlinks(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "sub"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "a.txt"), []byte("a"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "sub", "b.txt"), []byte("bb"), 0o644)
	outside := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(outside, []byte("no"), 0o600)
	_ = os.Symlink(outside, filepath.Join(root, "escape"))

	entries, err := WalkDir(root)
	if err != nil {
		t.Fatalf("WalkDir: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("got %d entries (%+v), want 3 (a.txt, sub, sub/b.txt)", len(entries), entries)
	}
	if entries[0].Path != "a.txt" || !entries[1].IsDir || entries[1].Path != "sub" || entries[2].Path != "sub/b.txt" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
}
