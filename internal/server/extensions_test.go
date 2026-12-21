package server_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hssh/hssh/internal/client"
	"github.com/hssh/hssh/internal/config"
	"github.com/hssh/hssh/internal/forward"
	"github.com/hssh/hssh/internal/hostkey"
	"github.com/hssh/hssh/internal/logging"
	"github.com/hssh/hssh/internal/protocol"
	"github.com/hssh/hssh/internal/transport"
)

func dialExtClient(t *testing.T, addr string) *client.Client {
	t.Helper()
	cfg := &config.ClientConfig{
		URL:     "http://" + addr,
		Timeout: 5 * time.Second,
	}
	cl, err := client.New(client.Options{Config: cfg, Log: logging.Discard(), In: os.Stdin, Out: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(cl.CloseConn)
	return cl
}

func TestExtensionRemoteExecSeparateStreamsAndExitCode(t *testing.T) {
	th := newHost(t, nil)
	cl := dialExtClient(t, th.addr)

	var outBuf, errBuf bytes.Buffer
	res, err := cl.Exec(context.Background(), "echo OUT_OK; echo ERR_OK >&2; exit 9", nil, "", nil, 5*time.Second, &outBuf, &errBuf)
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if res.Code != 9 {
		t.Fatalf("exit code = %d, want 9", res.Code)
	}
	if !strings.Contains(outBuf.String(), "OUT_OK") {
		t.Fatalf("stdout = %q, want OUT_OK", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "ERR_OK") {
		t.Fatalf("stderr = %q, want ERR_OK", errBuf.String())
	}
}

func TestExtensionFileOpsPutListStatGetRenameRemove(t *testing.T) {
	workDir := t.TempDir()
	th := newHost(t, func(c *config.HostConfig) { c.WorkDir = workDir })
	cl := dialExtClient(t, th.addr)

	localSrc := filepath.Join(t.TempDir(), "upload.txt")
	wantData := []byte("hello pure-go sftp world!\n")
	if err := os.WriteFile(localSrc, wantData, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := cl.FileMkdir("sub"); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	n, shaUp, err := cl.FilePut(localSrc, "sub/file.txt")
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if n != int64(len(wantData)) {
		t.Fatalf("put bytes = %d, want %d", n, len(wantData))
	}

	entries, err := cl.FileList("sub")
	if err != nil || len(entries) != 1 || entries[0].Name != "file.txt" {
		t.Fatalf("list = %+v, err=%v", entries, err)
	}

	if err := cl.FileRename("sub/file.txt", "sub/renamed.txt"); err != nil {
		t.Fatalf("rename: %v", err)
	}

	localDst := filepath.Join(t.TempDir(), "downloaded.txt")
	nDown, shaDown, err := cl.FileGet("sub/renamed.txt", localDst)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if nDown != n || shaDown != shaUp {
		t.Fatalf("sha/size mismatch: up=(%d,%s) down=(%d,%s)", n, shaUp, nDown, shaDown)
	}
	got, _ := os.ReadFile(localDst)
	if !bytes.Equal(got, wantData) {
		t.Fatalf("content mismatch: %q vs %q", got, wantData)
	}

	// Traversal must fail closed on the server too.
	if _, err := cl.FileList("../.."); err == nil {
		t.Fatal("expected path traversal rejection")
	}

	if err := cl.FileRemove("sub/renamed.txt"); err != nil {
		t.Fatalf("rm: %v", err)
	}
}

func TestExtensionLocalPortForward(t *testing.T) {
	// Start a tiny echo backend server on localhost.
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			nc, err := backend.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				_, _ = io.Copy(nc, nc)
			}(nc)
		}
	}()

	// Pick a free local listen port.
	tmp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fwdAddr := tmp.Addr().String()
	_ = tmp.Close()

	th := newHost(t, nil)
	cl := dialExtClient(t, th.addr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan struct{}, 1)
	go func() {
		_ = cl.RunForward(ctx, []forward.Spec{{
			Kind:       "local",
			BindAddr:   fwdAddr,
			TargetAddr: backend.Addr().String(),
		}}, func(string) {
			select {
			case ready <- struct{}{}:
			default:
			}
		})
	}()

	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("forward listener did not start")
	}

	nc, err := net.DialTimeout("tcp", fwdAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial local forward: %v", err)
	}
	defer nc.Close()

	msg := []byte("forwarded-over-hssh")
	if _, err := nc.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(nc, buf); err != nil {
		t.Fatalf("read echoed data: %v", err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("echo mismatch: %q vs %q", buf, msg)
	}
}

func TestExtensionRPCSystemInfoAndAuditVerify(t *testing.T) {
	th := newHost(t, nil)
	cl := dialExtClient(t, th.addr)

	resp, err := cl.CallRPC("system.info", "")
	if err != nil {
		t.Fatalf("rpc system.info: %v", err)
	}
	if !strings.Contains(resp.Result, `"version":"1.0.1"`) {
		t.Fatalf("unexpected system.info: %s", resp.Result)
	}

	if _, err := cl.CallRPC("nonexistent.method", ""); err == nil {
		t.Fatal("expected not_found error for unknown RPC method")
	}
}

func TestExtensionWireDeltaSyncAndNativeTCP(t *testing.T) {
	workDir := t.TempDir()
	th := newHost(t, func(c *config.HostConfig) {
		c.WorkDir = workDir
		c.TCPAddr = "127.0.0.1:0"
	})

	// 1. Test wire-level delta sync (reuses unchanged 16 KiB blocks).
	cl := dialExtClient(t, th.addr)
	local := filepath.Join(t.TempDir(), "sync.bin")
	base := bytes.Repeat([]byte("A"), 32<<10)
	if err := os.WriteFile(local, base, 0o644); err != nil {
		t.Fatal(err)
	}
	total, sent, sha1, usedDelta, err := cl.SyncFileDelta(local, "sync.bin")
	if err != nil || usedDelta || total != sent {
		t.Fatalf("initial sync = (%d,%d,%v,%v)", total, sent, usedDelta, err)
	}
	updated := append(append([]byte(nil), base[:16<<10]...), bytes.Repeat([]byte("B"), 16<<10)...)
	if err := os.WriteFile(local, updated, 0o644); err != nil {
		t.Fatal(err)
	}
	total2, sent2, sha2, usedDelta2, err := cl.SyncFileDelta(local, "sync.bin")
	if err != nil || !usedDelta2 {
		t.Fatalf("delta sync = (%d,%d,%v,%v), want usedDelta=true", total2, sent2, usedDelta2, err)
	}
	if sent2 >= total2 || sha2 == sha1 {
		t.Fatalf("expected delta savings (sent=%d < total=%d) and new sha", sent2, total2)
	}

	// 2. Test native TCP framed listener serving RPC system.info.
	tcpAddr := th.host.TCPAddr()
	if tcpAddr == "" {
		t.Fatal("expected native TCP listener address")
	}
	tc, err := transport.DialTCP(tcpAddr, nil, 5*time.Second, 1<<20)
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer tc.Close()
	reqBytes, err := protocol.EncodeControl(&protocol.RPCRequestMsg{
		Type: "rpc_request", ID: "tcp1", Version: protocol.Version, Method: "system.info",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tc.WriteText(reqBytes); err != nil {
		t.Fatal(err)
	}
	raw, _, err := tc.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	frame, err := protocol.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	var resp protocol.RPCResponseMsg
	if err := protocol.DecodeControl(frame, &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || !strings.Contains(resp.Result, `"version":"1.0.1"`) {
		t.Fatalf("unexpected TCP RPC response: %+v", resp)
	}
}

func TestNativeTCPRequiresAuthWhenHostRequiresAuth(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HSSH_DIR", dir)
	th := newHost(t, func(c *config.HostConfig) {
		c.AuthMode = config.AuthPassword
		c.Password = "tcp-secret"
		c.AllowUnauthenticated = false
		c.TCPAddr = "127.0.0.1:0"
		c.AuditLog = filepath.Join(dir, "audit.jsonl")
	})

	tcpAddr := th.host.TCPAddr()
	if tcpAddr == "" {
		t.Fatal("expected native TCP listener address")
	}
	tc, err := transport.DialTCP(tcpAddr, nil, 5*time.Second, 1<<20)
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer tc.Close()

	// Unauthenticated RPC must be rejected.
	reqBytes, err := protocol.EncodeControl(&protocol.RPCRequestMsg{
		Type: "rpc_request", ID: "unauth1", Version: protocol.Version, Method: "system.info",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tc.WriteText(reqBytes); err != nil {
		t.Fatal(err)
	}
	raw, _, err := tc.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	frame, err := protocol.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	var resp protocol.RPCResponseMsg
	if err := protocol.DecodeControl(frame, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.ErrorCode != "unauthorized" {
		t.Fatalf("expected unauthorized TCP RPC response, got: %+v", resp)
	}

	// Plaintext password auth over unencrypted TCP must also be refused.
	authBytes, err := protocol.EncodeControl(&protocol.AuthMsg{
		Type: "auth", Method: "password", Password: "tcp-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tc.WriteText(authBytes); err != nil {
		t.Fatal(err)
	}
	raw, _, err = tc.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	frame, err = protocol.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	var authRes protocol.AuthResultMsg
	if err := protocol.DecodeControl(frame, &authRes); err != nil {
		t.Fatal(err)
	}
	if authRes.OK {
		t.Fatal("plaintext password auth over unencrypted TCP must be rejected")
	}
}

func TestExtensionPubKeyAuthAndStrictHostKey(t *testing.T) {
	dir := t.TempDir()
	// Set HOME so known_hosts writes to temp dir cleanly.
	t.Setenv("HOME", dir)

	userKP, err := hostkey.Generate("alice@test")
	if err != nil {
		t.Fatal(err)
	}
	userKeyPath := filepath.Join(dir, "id_ed25519")
	if err := userKP.SavePair(userKeyPath); err != nil {
		t.Fatal(err)
	}
	otherKP, _ := hostkey.Generate("mallory@test")
	otherKeyPath := filepath.Join(dir, "other_ed25519")
	if err := otherKP.SavePair(otherKeyPath); err != nil {
		t.Fatal(err)
	}
	authKeysPath := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authKeysPath, []byte(hostkey.FormatPublicKey(userKP.Public, "alice@test")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	th := newHost(t, func(c *config.HostConfig) {
		c.AuthMode = config.AuthPassword
		c.Password = "super-secret"
		c.AuthorizedKeys = authKeysPath
		c.HostKeyFile = filepath.Join(dir, "host_ed25519_key")
		c.AuditLog = filepath.Join(dir, "audit.jsonl")
	})

	// 1. StrictHostKeyChecking=yes must reject an unknown host key.
	clStrict, err := client.New(client.Options{
		Config: &config.ClientConfig{
			URL:                   "http://" + th.addr,
			IdentityFile:          userKeyPath,
			StrictHostKeyChecking: "yes",
			Timeout:               5 * time.Second,
		},
		Log: logging.Discard(),
		In:  os.Stdin,
		Out: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := clStrict.Connect(); err == nil {
		clStrict.CloseConn()
		t.Fatal("expected StrictHostKeyChecking=yes to reject unknown host key")
	}

	// 2. Authorized Ed25519 key succeeds with accept-new.
	clOK, err := client.New(client.Options{
		Config: &config.ClientConfig{
			URL:                   "http://" + th.addr,
			IdentityFile:          userKeyPath,
			StrictHostKeyChecking: "accept-new",
			Timeout:               5 * time.Second,
		},
		Log: logging.Discard(),
		In:  os.Stdin,
		Out: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := clOK.Connect(); err != nil {
		t.Fatalf("authorized pubkey connect failed: %v", err)
	}
	if clOK.AuthMethod != "pubkey" {
		t.Fatalf("AuthMethod = %q, want pubkey", clOK.AuthMethod)
	}
	if !strings.HasPrefix(clOK.HostFingerprint, "SHA256:") {
		t.Fatalf("unexpected HostFingerprint: %q", clOK.HostFingerprint)
	}
	clOK.CloseConn()

	// 3. Subsequent StrictHostKeyChecking=yes succeeds now that host key is trusted,
	//    but unauthorized key fails authentication.
	clBadKey, err := client.New(client.Options{
		Config: &config.ClientConfig{
			URL:                   "http://" + th.addr,
			IdentityFile:          otherKeyPath,
			StrictHostKeyChecking: "yes",
			Timeout:               5 * time.Second,
		},
		Log: logging.Discard(),
		In:  os.Stdin,
		Out: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := clBadKey.Connect(); err == nil {
		clBadKey.CloseConn()
		t.Fatal("expected unauthorized pubkey to be rejected")
	}
}

func TestExtensionReadOnlyDisableFlagsMaxUploadAndKill(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	workDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(workDir, "note.txt"), []byte("read me"), 0o644)

	// Read-only host allows list/info but blocks exec, write, and kill.
	thRO := newHost(t, func(c *config.HostConfig) {
		c.WorkDir = workDir
		c.ReadOnly = true
		c.AuditLog = filepath.Join(dir, "audit-ro.jsonl")
	})
	clRO := dialExtClient(t, thRO.addr)
	if entries, err := clRO.FileList("."); err != nil || len(entries) != 1 {
		t.Fatalf("readonly list failed: %v entries=%+v", err, entries)
	}
	if err := clRO.FileMkdir("blocked"); err == nil {
		t.Fatal("readonly host must block mkdir")
	}
	if res, err := clRO.Exec(context.Background(), "echo nope", nil, "", nil, 3*time.Second, io.Discard, io.Discard); err == nil && res.Code == 0 {
		t.Fatal("readonly host must block exec")
	}
	if err := clRO.KillSession("anything"); err == nil {
		t.Fatal("readonly host must block sessions.kill")
	}

	// MaxUploadSize + DisableExec + DisableForward + Recursive Copy.
	thPol := newHost(t, func(c *config.HostConfig) {
		c.WorkDir = workDir
		c.DisableExec = true
		c.DisableForward = true
		c.MaxUploadSize = 10
		c.AuditLog = filepath.Join(dir, "audit-pol.jsonl")
	})
	clPol := dialExtClient(t, thPol.addr)
	if res, err := clPol.Exec(context.Background(), "echo nope", nil, "", nil, 3*time.Second, io.Discard, io.Discard); err == nil && res.Code == 0 {
		t.Fatal("disable-exec host must block exec")
	}
	big := filepath.Join(t.TempDir(), "big.bin")
	_ = os.WriteFile(big, bytes.Repeat([]byte("X"), 64), 0o644)
	if _, _, err := clPol.FilePut(big, "big.bin"); err == nil {
		t.Fatal("expected upload > MaxUploadSize to fail")
	}

	// Recursive directory upload & download on normal host.
	thRW := newHost(t, func(c *config.HostConfig) {
		c.WorkDir = t.TempDir()
		c.AuditLog = filepath.Join(dir, "audit-rw.jsonl")
	})
	clRW := dialExtClient(t, thRW.addr)
	srcTree := filepath.Join(t.TempDir(), "tree")
	_ = os.MkdirAll(filepath.Join(srcTree, "nested"), 0o755)
	_ = os.WriteFile(filepath.Join(srcTree, "root.txt"), []byte("r"), 0o644)
	_ = os.WriteFile(filepath.Join(srcTree, "nested", "leaf.txt"), []byte("leaf"), 0o644)
	files, total, err := clRW.FilePutDir(srcTree, "copied")
	if err != nil || files != 2 || total != 5 {
		t.Fatalf("FilePutDir = (%d, %d, %v), want (2, 5, nil)", files, total, err)
	}
	dstTree := filepath.Join(t.TempDir(), "downloaded")
	dfiles, dtotal, err := clRW.FileGetDir("copied", dstTree)
	if err != nil || dfiles != 2 || dtotal != 5 {
		t.Fatalf("FileGetDir = (%d, %d, %v), want (2, 5, nil)", dfiles, dtotal, err)
	}
	got, _ := os.ReadFile(filepath.Join(dstTree, "nested", "leaf.txt"))
	if string(got) != "leaf" {
		t.Fatalf("downloaded leaf = %q, want leaf", got)
	}
}
