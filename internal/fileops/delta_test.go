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
