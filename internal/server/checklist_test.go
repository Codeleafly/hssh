package server_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hssh/hssh/internal/audit"
	"github.com/hssh/hssh/internal/config"
	"github.com/hssh/hssh/internal/fileops"
	"github.com/hssh/hssh/internal/protocol"
)

func TestExecFiltersHostAndClientEnv(t *testing.T) {
	t.Setenv("HSSH_PASSWORD", "super-host-pw")
	t.Setenv("HSSH_TOKEN", "super-host-tok")
	t.Setenv("NGROK_AUTHTOKEN", "super-ngrok-tok")

	th := newHost(t, func(c *config.HostConfig) {
		c.AuditLog = filepath.Join(t.TempDir(), "audit.jsonl")
	})
	cl := dialExtClient(t, th.addr)
	defer cl.CloseConn()

	var stdout, stderr bytes.Buffer
	res, err := cl.Exec(context.Background(), "env", nil, "", map[string]string{
		"SAFE_CUSTOM":    "hello_ok",
		"LD_PRELOAD":     "/evil.so",
		"PATH":           "/evil/bin",
		"HSSH_PASSWORD":  "injected",
		"PROMPT_COMMAND": "id",
	}, 5*time.Second, &stdout, &stderr)
	if err != nil || res.Code != 0 {
		t.Fatalf("exec env failed: res=%+v err=%v stderr=%s", res, err, stderr.String())
	}
	out := stdout.String()
	for _, secret := range []string{"super-host-pw", "super-host-tok", "super-ngrok-tok", "LD_PRELOAD=", "/evil/bin", "PROMPT_COMMAND=", "HSSH_PASSWORD="} {
		if strings.Contains(out, secret) {
			t.Fatalf("exec env leaked/accepted forbidden value %q in output:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "SAFE_CUSTOM=hello_ok") {
		t.Fatalf("expected safe client env var SAFE_CUSTOM=hello_ok in output:\n%s", out)
	}
}

func TestSessionsAndExtensionsDoNotConsumeSessionSlot(t *testing.T) {
	th := newHost(t, func(c *config.HostConfig) {
		c.MaxSessions = 1
		c.AuditLog = filepath.Join(t.TempDir(), "audit.jsonl")
	})

	// 1. Exec completes and never leaves/consumes a session slot.
	extCl := dialExtClient(t, th.addr)
	if res, err := extCl.Exec(context.Background(), "echo ok", nil, "", nil, 5*time.Second, &bytes.Buffer{}, &bytes.Buffer{}); err != nil || res.Code != 0 {
		t.Fatalf("exec failed: %+v %v", res, err)
	}
	if cnt := th.host.Sessions().Count(); cnt != 0 {
		t.Fatalf("exec consumed session slot: count=%d, want 0", cnt)
	}
	extCl.CloseConn()

	// 2. Sessions query returns empty list with no phantom "(this one)" entry.
	rc := dialRaw(t, "ws://"+th.addr+"/connect", nil)
	rc.sendText(&protocol.HelloMsg{Type: "hello", Protocol: protocol.Version, Client: "test", Version: "1"})
	_ = rc.read() // auth prompt
	rc.sendText(&protocol.AuthMsg{Type: "auth", Method: "none"})
	_ = rc.read() // auth ok
	rc.sendText(&protocol.SessionsRequestMsg{Type: "sessions_request"})
	f := rc.read()
	if f.Op != protocol.MessageSessionsList {
		t.Fatalf("expected sessions_list, got %s", f.Op)
	}
	var list protocol.SessionsListMsg
	if err := protocol.DecodeControl(f, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Sessions) != 0 {
		t.Fatalf("expected 0 sessions (no phantom self entry), got %d: %+v", len(list.Sessions), list.Sessions)
	}
	if cnt := th.host.Sessions().Count(); cnt != 0 {
		t.Fatalf("sessions query consumed slot: count=%d, want 0", cnt)
	}
}

func TestDeltaApplyRejectsEmptyAndMismatchedSHA256(t *testing.T) {
	workDir := t.TempDir()
	basis := []byte("hello world basis data 1234567890")
	_ = os.WriteFile(filepath.Join(workDir, "f.txt"), basis, 0o600)

	th := newHost(t, func(c *config.HostConfig) {
		c.WorkDir = workDir
		c.AuditLog = filepath.Join(t.TempDir(), "audit.jsonl")
	})
	cl := dialExtClient(t, th.addr)
	defer cl.CloseConn()

	sendFileReq := func(req *protocol.FileRequestMsg) protocol.FileReplyMsg {
		t.Helper()
		b, err := protocol.EncodeControl(req)
		if err != nil {
			t.Fatal(err)
		}
		if err := cl.Conn().WriteText(b); err != nil {
			t.Fatal(err)
		}
		raw, _, err := cl.Conn().ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		f, err := protocol.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		var rep protocol.FileReplyMsg
		if err := protocol.DecodeControl(f, &rep); err != nil {
			t.Fatal(err)
		}
		return rep
	}

	// Empty plan.SHA256 must fail.
	emptyPlan, _ := json.Marshal(fileops.DeltaPlan{BlockSize: 16, Ops: []fileops.DeltaOp{{CopyIndex: 0}}})
	rep := sendFileReq(&protocol.FileRequestMsg{Type: "file_request", ID: "d1", Op: "delta_apply", Path: "f.txt", Delta: string(emptyPlan)})
	if rep.OK {
		t.Fatal("delta_apply with empty plan.SHA256 must be rejected")
	}

	// Mismatched req.SHA256 vs plan.SHA256 must fail.
	sigs, _ := fileops.ComputeSignatures(bytes.NewReader(basis), 16)
	validPlan := fileops.ComputeDelta(basis, sigs, 16)
	rawValid, _ := json.Marshal(validPlan)
	rep2 := sendFileReq(&protocol.FileRequestMsg{Type: "file_request", ID: "d2", Op: "delta_apply", Path: "f.txt", Delta: string(rawValid), SHA256: strings.Repeat("a", 64)})
	if rep2.OK {
		t.Fatal("delta_apply with mismatched req.SHA256 must be rejected")
	}

	// Valid plan succeeds via streaming ApplyDeltaFile.
	rep3 := sendFileReq(&protocol.FileRequestMsg{Type: "file_request", ID: "d3", Op: "delta_apply", Path: "f.txt", Delta: string(rawValid), SHA256: strings.ToUpper(validPlan.SHA256)})
	if !rep3.OK || !strings.EqualFold(rep3.SHA256, validPlan.SHA256) {
		t.Fatalf("valid delta_apply failed: %+v", rep3)
	}
}

func TestFilePutStartRejectsDuplicateID(t *testing.T) {
	workDir := t.TempDir()
	th := newHost(t, func(c *config.HostConfig) {
		c.WorkDir = workDir
		c.AuditLog = filepath.Join(t.TempDir(), "audit.jsonl")
	})
	cl := dialExtClient(t, th.addr)
	defer cl.CloseConn()

	sendFileReq := func(req *protocol.FileRequestMsg) protocol.FileReplyMsg {
		t.Helper()
		b, err := protocol.EncodeControl(req)
		if err != nil {
			t.Fatal(err)
		}
		if err := cl.Conn().WriteText(b); err != nil {
			t.Fatal(err)
		}
		raw, _, err := cl.Conn().ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		f, _ := protocol.Decode(raw)
		var rep protocol.FileReplyMsg
		_ = protocol.DecodeControl(f, &rep)
		return rep
	}

	if rep := sendFileReq(&protocol.FileRequestMsg{Type: "file_request", ID: "dup1", Op: "put_start", Path: "a.txt", Size: 10}); !rep.OK {
		t.Fatalf("first put_start failed: %+v", rep)
	}
	if rep := sendFileReq(&protocol.FileRequestMsg{Type: "file_request", ID: "dup1", Op: "put_start", Path: "b.txt", Size: 10}); rep.OK {
		t.Fatal("duplicate active put_start with same ID must be rejected")
	}
	// Cancel cleans up the first upload temp file.
	if rep := sendFileReq(&protocol.FileRequestMsg{Type: "file_request", ID: "dup1", Op: "cancel"}); !rep.OK {
		t.Fatalf("cancel failed: %+v", rep)
	}
	entries, _ := os.ReadDir(workDir)
	if len(entries) != 0 {
		t.Fatalf("expected no leaked temp files, found: %+v", entries)
	}
}

func TestAuditLogUsesRealActorIdentity(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	th := newHost(t, func(c *config.HostConfig) {
		c.WorkDir = dir
		c.AuditLog = auditPath
	})
	cl := dialExtClient(t, th.addr)
	_, err := cl.Exec(context.Background(), "echo hi", nil, "", nil, 5*time.Second, &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cl.CallRPC("system.info", "")
	cl.CloseConn()

	f, err := os.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sawExec, sawRPC := false, false
	for sc.Scan() {
		var ev audit.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Actor == "client" || ev.Actor == "" {
			t.Fatalf("audit event used placeholder actor %q: %+v", ev.Actor, ev)
		}
		if ev.Action == "exec" {
			sawExec = true
		}
		if ev.Action == "rpc" {
			sawRPC = true
		}
	}
	if !sawExec || !sawRPC {
		t.Fatalf("missing audit events: exec=%v rpc=%v", sawExec, sawRPC)
	}
}

func TestFilePutExactMultipleOf64KiBAndZeroBytes(t *testing.T) {
	workDir := t.TempDir()
	th := newHost(t, func(c *config.HostConfig) {
		c.WorkDir = workDir
		c.AuditLog = filepath.Join(t.TempDir(), "audit.jsonl")
	})
	cl := dialExtClient(t, th.addr)
	defer cl.CloseConn()

	// Exact 64 KiB file.
	exactSrc := filepath.Join(t.TempDir(), "exact.bin")
	exactData := bytes.Repeat([]byte("A"), fileops.DefaultChunkSize)
	_ = os.WriteFile(exactSrc, exactData, 0o600)
	n, _, err := cl.FilePut(exactSrc, "exact.bin")
	if err != nil || n != int64(len(exactData)) {
		t.Fatalf("FilePut exact 64KiB = (%d, %v)", n, err)
	}

	// Zero-byte file.
	zeroSrc := filepath.Join(t.TempDir(), "zero.bin")
	_ = os.WriteFile(zeroSrc, nil, 0o600)
	n0, _, err := cl.FilePut(zeroSrc, "zero.bin")
	if err != nil || n0 != 0 {
		t.Fatalf("FilePut zero bytes = (%d, %v)", n0, err)
	}
}
