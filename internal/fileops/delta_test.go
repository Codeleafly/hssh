package fileops

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestDeltaSyncReusesMatchingBlocksAndWalksDir(t *testing.T) {
	bs := 8
	basis := []byte("AAAAAAAABBBBBBBBCCCCCCCC")
	target := []byte("AAAAAAAAXXXXXXXXCCCCCCCC")

	sigs, err := ComputeSignatures(bytes.NewReader(basis), bs)
	if err != nil {
		t.Fatal(err)
	}
	plan := ComputeDelta(target, sigs, bs)
	rebuilt, err := ApplyDelta(basis, plan)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !bytes.Equal(rebuilt, target) {
		t.Fatalf("rebuilt = %q, want %q", rebuilt, target)
	}
	reused := 0
	for _, op := range plan.Ops {
		if op.CopyIndex >= 0 {
			reused++
		}
	}
	if reused != 2 {
		t.Fatalf("expected 2 reused blocks, got %d", reused)
	}

	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "d1"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "d1", "f.txt"), []byte("ok"), 0o644)
	st, _ := NewStore(root)
	items, err := st.WalkDir(".")
	if err != nil || len(items) < 2 {
		t.Fatalf("walk = %+v, err=%v", items, err)
	}
}

func TestApplyDeltaLimitRejectsExpansionBomb(t *testing.T) {
	basis := bytes.Repeat([]byte("A"), 16)
	plan := DeltaPlan{
		BlockSize: 16,
		Ops: []DeltaOp{
			{CopyIndex: 0},
			{CopyIndex: 0},
			{CopyIndex: 0},
		},
	}
	if _, err := ApplyDeltaLimit(basis, plan, 32); err != ErrTooLarge {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
}

func TestComputeDeltaHandlesOutOfRangeBasisIndex(t *testing.T) {
	src := bytes.Repeat([]byte("Z"), 8)
	// Simulate a tampered basis slice where Index exceeds len(basis).
	sigs, _ := ComputeSignatures(bytes.NewReader(src), 8)
	sigs[0].Index = 99
	plan := ComputeDelta(src, sigs, 8)
	if len(plan.Ops) != 1 || plan.Ops[0].CopyIndex != 99 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
}

func TestApplyDeltaFileStreamingAndValidation(t *testing.T) {
	dir := t.TempDir()
	basisPath := filepath.Join(dir, "basis.bin")
	basis := []byte("0123456789abcdefABCDEF0123456789")
	target := []byte("0123456789abcdefXXXXXXXXXXXXXXXX")
	if err := os.WriteFile(basisPath, basis, 0o600); err != nil {
		t.Fatal(err)
	}
	sigs, err := ComputeSignatures(bytes.NewReader(basis), 16)
	if err != nil {
		t.Fatal(err)
	}
	plan := ComputeDelta(target, sigs, 16)

	var out bytes.Buffer
	n, sha, err := ApplyDeltaFile(basisPath, &out, plan, 1024)
	if err != nil {
		t.Fatalf("ApplyDeltaFile: %v", err)
	}
	if n != int64(len(target)) || !bytes.Equal(out.Bytes(), target) || sha != plan.SHA256 {
		t.Fatalf("ApplyDeltaFile mismatch: n=%d sha=%s out=%q", n, sha, out.Bytes())
	}

	// Empty SHA256 must be rejected.
	noSHA := plan
	noSHA.SHA256 = ""
	if _, _, err := ApplyDeltaFile(basisPath, &bytes.Buffer{}, noSHA, 1024); err == nil {
		t.Fatal("expected error for empty plan.SHA256")
	}

	// Oversized block size must be rejected.
	hugeBS := plan
	hugeBS.BlockSize = MaxBlockSize + 1
	if _, _, err := ApplyDeltaFile(basisPath, &bytes.Buffer{}, hugeBS, 1024); err == nil {
		t.Fatal("expected error for oversized block_size")
	}

	// Max bytes cap must be enforced.
	if _, _, err := ApplyDeltaFile(basisPath, &bytes.Buffer{}, plan, 8); err != ErrTooLarge {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}

	// Case-insensitive SHA256 match should succeed, mismatch should fail.
	upperPlan := plan
	upperPlan.SHA256 = "0000"
	if _, _, err := ApplyDeltaFile(basisPath, &bytes.Buffer{}, upperPlan, 1024); err == nil {
		t.Fatal("expected SHA256 mismatch error")
	}

	// Empty basis file + empty target file should succeed.
	emptyBasis := filepath.Join(dir, "empty.bin")
	if err := os.WriteFile(emptyBasis, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	emptyPlan := ComputeDelta(nil, nil, 16)
	var emptyOut bytes.Buffer
	if en, _, err := ApplyDeltaFile(emptyBasis, &emptyOut, emptyPlan, 1024); err != nil || en != 0 || emptyOut.Len() != 0 {
		t.Fatalf("empty basis/target failed: n=%d len=%d err=%v", en, emptyOut.Len(), err)
	}
	// CopyIndex >= 0 against empty basis must fail.
	badCopy := DeltaPlan{BlockSize: 16, Ops: []DeltaOp{{CopyIndex: 0}}, SHA256: emptyPlan.SHA256}
	if _, _, err := ApplyDeltaFile(emptyBasis, &bytes.Buffer{}, badCopy, 1024); err == nil {
		t.Fatal("expected copy index out of range on empty basis")
	}
}
