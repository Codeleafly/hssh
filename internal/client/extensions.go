package client

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hssh/hssh/internal/fileops"
	"github.com/hssh/hssh/internal/forward"
	"github.com/hssh/hssh/internal/protocol"
	"github.com/hssh/hssh/internal/wsx"
)

func nextReqID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Conn returns the active underlying WebSocket connection for extension ops.
func (c *Client) Conn() *wsx.Conn { return c.conn }

// CloseConn closes the underlying connection politely.
func (c *Client) CloseConn() {
	if c.conn != nil {
		_ = c.sendControl(&protocol.DisconnectMsg{Type: "disconnect", Reason: "done"})
		c.conn.CloseWith(wsxCloseNormal, "done")
	}
}

// ExecResult summarizes a completed remote command execution.
type ExecResult struct {
	Code   int
	Signal string
	Error  string
}

// Exec runs a single non-interactive command over the connected HSSH client,
// streaming stdout and stderr separately.
func (c *Client) Exec(ctx context.Context, command string, args []string, cwd string, env map[string]string, timeout time.Duration, stdout, stderr io.Writer) (ExecResult, error) {
	id := nextReqID()
	req := &protocol.ExecRequestMsg{
		Type:      "exec_request",
		ID:        id,
		Command:   command,
		Args:      args,
		Cwd:       cwd,
		Env:       env,
		TimeoutMS: timeout.Milliseconds(),
	}
	if err := c.sendControl(req); err != nil {
		return ExecResult{}, err
	}
	_ = c.conn.ClearReadDeadline()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = c.sendControl(&protocol.ExecCancelMsg{Type: "exec_cancel", ID: id})
		case <-done:
		}
	}()

	for {
		raw, _, err := c.conn.ReadMessage()
		if err != nil {
			return ExecResult{}, wsx.NormaliseClose(err)
		}
		frame, err := protocol.Decode(raw)
		if err != nil {
			continue
		}
		switch frame.Op {
		case protocol.MessageExecStdout:
			var m protocol.ExecOutputMsg
			if protocol.DecodeControl(frame, &m) == nil && m.ID == id && stdout != nil {
				if b, err := base64.StdEncoding.DecodeString(m.Data); err == nil {
					_, _ = stdout.Write(b)
				}
			}
		case protocol.MessageExecStderr:
			var m protocol.ExecOutputMsg
			if protocol.DecodeControl(frame, &m) == nil && m.ID == id && stderr != nil {
				if b, err := base64.StdEncoding.DecodeString(m.Data); err == nil {
					_, _ = stderr.Write(b)
				}
			}
		case protocol.MessageExecExit:
			var m protocol.ExecExitMsg
			if err := protocol.DecodeControl(frame, &m); err != nil {
				return ExecResult{}, err
			}
			if m.ID != id {
				continue
			}
			return ExecResult{Code: m.Code, Signal: m.Signal, Error: m.Error}, nil
		case protocol.MessageError:
			var m protocol.ErrorMsg
			if protocol.DecodeControl(frame, &m) == nil {
				return ExecResult{}, errors.New(m.Message)
			}
		}
	}
}

func (c *Client) fileRPC(req *protocol.FileRequestMsg) (*protocol.FileReplyMsg, error) {
	if req.ID == "" {
		req.ID = nextReqID()
	}
	req.Type = "file_request"
	if err := c.sendControl(req); err != nil {
		return nil, err
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	defer func() { _ = c.conn.ClearReadDeadline() }()
	for {
		raw, _, err := c.conn.ReadMessage()
		if err != nil {
			return nil, wsx.NormaliseClose(err)
		}
		frame, err := protocol.Decode(raw)
		if err != nil {
			continue
		}
		if frame.Op == protocol.MessageFileReply {
			var reply protocol.FileReplyMsg
			if err := protocol.DecodeControl(frame, &reply); err != nil {
				return nil, err
			}
			if reply.ID != req.ID {
				continue
			}
			if !reply.OK {
				return nil, errors.New(reply.Error)
			}
			return &reply, nil
		}
	}
}

// FileList lists remote directory entries.
func (c *Client) FileList(path string) ([]protocol.FileEntry, error) {
	r, err := c.fileRPC(&protocol.FileRequestMsg{Op: "list", Path: path})
	if err != nil {
		return nil, err
	}
	return r.Entries, nil
}

// FileStat fetches metadata for a remote path.
func (c *Client) FileStat(path string) (*protocol.FileEntry, error) {
	r, err := c.fileRPC(&protocol.FileRequestMsg{Op: "stat", Path: path})
	if err != nil {
		return nil, err
	}
	return r.Stat, nil
}

// FileMkdir creates a remote directory.
func (c *Client) FileMkdir(path string) error {
	_, err := c.fileRPC(&protocol.FileRequestMsg{Op: "mkdir", Path: path})
	return err
}

// FileRemove removes a remote file or directory.
func (c *Client) FileRemove(path string) error {
	_, err := c.fileRPC(&protocol.FileRequestMsg{Op: "rm", Path: path})
	return err
}

// FileRename renames or moves a remote file or directory.
func (c *Client) FileRename(src, dst string) error {
	_, err := c.fileRPC(&protocol.FileRequestMsg{Op: "rename", Path: src, Target: dst})
	return err
}

// FileGet downloads remotePath into localPath atomically with SHA-256 verification.
func (c *Client) FileGet(remotePath, localPath string) (int64, string, error) {
	id := nextReqID()
	reply, err := c.fileRPC(&protocol.FileRequestMsg{ID: id, Op: "get_start", Path: remotePath})
	if err != nil {
		return 0, "", err
	}

	dir := filepath.Dir(localPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0, "", err
	}
	tmp, err := os.CreateTemp(dir, ".hssh-get-*")
	if err != nil {
		return 0, "", err
	}
	tmpPath := tmp.Name()
	var written int64

	_ = c.conn.ClearReadDeadline()
	for {
		raw, _, err := c.conn.ReadMessage()
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return 0, "", wsx.NormaliseClose(err)
		}
		frame, err := protocol.Decode(raw)
		if err != nil || frame.Op != protocol.MessageFileData {
			continue
		}
		var m protocol.FileDataMsg
		if err := protocol.DecodeControl(frame, &m); err != nil || m.ID != id {
			continue
		}
		if m.Data != "" {
			data, err := base64.StdEncoding.DecodeString(m.Data)
			if err != nil {
				_ = tmp.Close()
				_ = os.Remove(tmpPath)
				return 0, "", err
			}
			n, err := tmp.Write(data)
			if err != nil {
				_ = tmp.Close()
				_ = os.Remove(tmpPath)
				return 0, "", err
			}
			written += int64(n)
		}
		if m.EOF {
			break
		}
	}
	_ = tmp.Close()

	sha, err := fileops.CommitTemp(tmpPath, localPath, reply.SHA256, reply.Mode)
	if err != nil {
		return 0, "", err
	}
	return written, sha, nil
}

// FilePut uploads localPath to remotePath atomically with SHA-256 verification.
func (c *Client) FilePut(localPath, remotePath string) (int64, string, error) {
	fi, err := os.Stat(localPath)
	if err != nil {
		return 0, "", err
	}
	if fi.IsDir() {
		return 0, "", errors.New("fileops: cannot upload directory with put")
	}
	sha, size, err := fileops.FileSHA256(localPath)
	if err != nil {
		return 0, "", err
	}

	id := nextReqID()
	if _, err := c.fileRPC(&protocol.FileRequestMsg{
		ID:     id,
		Op:     "put_start",
		Path:   remotePath,
		Size:   size,
		Mode:   uint32(fi.Mode().Perm()),
		SHA256: sha,
	}); err != nil {
		return 0, "", err
	}

	f, err := os.Open(localPath)
	if err != nil {
		_, _ = c.fileRPC(&protocol.FileRequestMsg{ID: id, Op: "cancel"})
		return 0, "", err
	}
	defer f.Close()

	buf := make([]byte, fileops.DefaultChunkSize)
	var offset int64
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			if err := c.sendControl(&protocol.FileDataMsg{
				Type:   "file_data",
				ID:     id,
				Offset: offset,
				Data:   base64.StdEncoding.EncodeToString(buf[:n]),
				EOF:    rerr == io.EOF,
			}); err != nil {
				return 0, "", err
			}
			offset += int64(n)
		}
		if rerr == io.EOF {
			if n == 0 {
				if err := c.sendControl(&protocol.FileDataMsg{
					Type:   "file_data",
					ID:     id,
					Offset: offset,
					EOF:    true,
				}); err != nil {
					return 0, "", err
				}
			}
			break
		}
		if rerr != nil {
			return 0, "", rerr
		}
	}

	reply, err := c.fileRPC(&protocol.FileRequestMsg{ID: id, Op: "put_commit"})
	if err != nil {
		return 0, "", err
	}
	return offset, reply.SHA256, nil
}

// RunForward runs local (-L), remote (-R), and dynamic SOCKS5 (-D) port
// forwarding until ctx is cancelled or the connection closes.
func (c *Client) RunForward(ctx context.Context, specs []forward.Spec, logFn func(string)) error {
	var (
		mu       sync.Mutex
		nextID   atomic.Uint32
		streams  = make(map[uint32]net.Conn)
		openedCh = make(map[uint32]chan protocol.FwdOpenedMsg)
		rTargets = make(map[string]string)
		rPending = make(map[uint32]string)
		listeners []net.Listener
		wmu      sync.Mutex
	)
	send := func(msg any) error {
		b, err := protocol.EncodeControl(msg)
		if err != nil {
			return err
		}
		wmu.Lock()
		defer wmu.Unlock()
		return c.conn.WriteText(b)
	}
	cleanup := func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
		mu.Lock()
		for id, nc := range streams {
			_ = nc.Close()
			delete(streams, id)
		}
		mu.Unlock()
	}
	defer cleanup()

	go func() {
		<-ctx.Done()
		cleanup()
		c.CloseConn()
	}()

	pumpLocal := func(sid uint32, nc net.Conn) {
		defer func() {
			_ = nc.Close()
			mu.Lock()
			delete(streams, sid)
			mu.Unlock()
			_ = send(&protocol.FwdCloseMsg{Type: "fwd_close", StreamID: sid})
		}()
		buf := make([]byte, 32<<10)
		for {
			n, err := nc.Read(buf)
			if n > 0 {
				if werr := send(&protocol.FwdDataMsg{
					Type:     "fwd_data",
					StreamID: sid,
					Data:     base64.StdEncoding.EncodeToString(buf[:n]),
				}); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}

	openRemote := func(sid uint32, kind, addr string) (protocol.FwdOpenedMsg, error) {
		ch := make(chan protocol.FwdOpenedMsg, 1)
		mu.Lock()
		openedCh[sid] = ch
		mu.Unlock()
		defer func() {
			mu.Lock()
			delete(openedCh, sid)
			mu.Unlock()
		}()
		if err := send(&protocol.FwdOpenMsg{Type: "fwd_open", StreamID: sid, Kind: kind, Address: addr}); err != nil {
			return protocol.FwdOpenedMsg{}, err
		}
		select {
		case res := <-ch:
			return res, nil
		case <-time.After(15 * time.Second):
			return protocol.FwdOpenedMsg{}, errors.New("forward open timed out")
		case <-ctx.Done():
			return protocol.FwdOpenedMsg{}, ctx.Err()
		}
	}

	for _, sp := range specs {
		sp := sp
		switch sp.Kind {
		case "local":
			ln, err := net.Listen("tcp", sp.BindAddr)
			if err != nil {
				return err
			}
			listeners = append(listeners, ln)
			if logFn != nil {
				logFn(fmt.Sprintf("local forward %s -> %s", ln.Addr(), sp.TargetAddr))
			}
			go func() {
				for {
					nc, err := ln.Accept()
					if err != nil {
						return
					}
					go func(nc net.Conn) {
						sid := nextID.Add(1)
						res, err := openRemote(sid, "direct-tcpip", sp.TargetAddr)
						if err != nil || !res.OK {
							_ = nc.Close()
							return
						}
						mu.Lock()
						streams[sid] = nc
						mu.Unlock()
						pumpLocal(sid, nc)
					}(nc)
				}
			}()

		case "dynamic":
			ln, err := net.Listen("tcp", sp.BindAddr)
			if err != nil {
				return err
			}
			listeners = append(listeners, ln)
			if logFn != nil {
				logFn(fmt.Sprintf("SOCKS5 dynamic forward on %s", ln.Addr()))
			}
			go func() {
				for {
					nc, err := ln.Accept()
					if err != nil {
						return
					}
					go func(nc net.Conn) {
						_ = nc.SetReadDeadline(time.Now().Add(10 * time.Second))
						target, err := forward.HandshakeSOCKS5(nc)
						if err != nil {
							_ = nc.Close()
							return
						}
						_ = nc.SetReadDeadline(time.Time{})
						sid := nextID.Add(1)
						res, err := openRemote(sid, "direct-tcpip", target)
						if err != nil || !res.OK {
							_ = forward.ReplySOCKS5Fail(nc, 0x05)
							_ = nc.Close()
							return
						}
						if err := forward.ReplySOCKS5Success(nc); err != nil {
							_ = send(&protocol.FwdCloseMsg{Type: "fwd_close", StreamID: sid})
							_ = nc.Close()
							return
						}
						mu.Lock()
						streams[sid] = nc
						mu.Unlock()
						pumpLocal(sid, nc)
					}(nc)
				}
			}()

		case "remote":
			mu.Lock()
			rTargets[sp.BindAddr] = sp.TargetAddr
			mu.Unlock()
			sid := nextID.Add(1)
			mu.Lock()
			rPending[sid] = sp.TargetAddr
			mu.Unlock()
			go func() {
				res, err := openRemote(sid, "remote-listen", sp.BindAddr)
				if err != nil || !res.OK {
					mu.Lock()
					delete(rPending, sid)
					mu.Unlock()
					if logFn != nil {
						logFn(fmt.Sprintf("remote forward %s failed: %v %s", sp.BindAddr, err, res.Error))
					}
					return
				}
				mu.Lock()
				rTargets[res.Address] = sp.TargetAddr
				delete(rPending, sid)
				mu.Unlock()
				if logFn != nil {
					logFn(fmt.Sprintf("remote forward %s -> %s", res.Address, sp.TargetAddr))
				}
			}()
		}
	}

	_ = c.conn.ClearReadDeadline()
	for {
		raw, _, err := c.conn.ReadMessage()
		if err != nil {
			return wsx.NormaliseClose(err)
		}
		frame, err := protocol.Decode(raw)
		if err != nil {
			continue
		}
		switch frame.Op {
		case protocol.MessageFwdOpened:
			var m protocol.FwdOpenedMsg
			if protocol.DecodeControl(frame, &m) == nil {
				mu.Lock()
				if m.OK && m.Address != "" {
					if target, ok := rPending[m.StreamID]; ok {
						rTargets[m.Address] = target
						delete(rPending, m.StreamID)
					}
				}
				ch := openedCh[m.StreamID]
				mu.Unlock()
				if ch != nil {
					ch <- m
				}
			}
		case protocol.MessageFwdOpen:
			var m protocol.FwdOpenMsg
			if protocol.DecodeControl(frame, &m) == nil && m.Kind == "remote-accept" {
				mu.Lock()
				target := rTargets[m.Address]
				mu.Unlock()
				go func(sid uint32, target string) {
					if target == "" {
						_ = send(&protocol.FwdCloseMsg{Type: "fwd_close", StreamID: sid, Reason: "unknown remote forward target"})
						return
					}
					nc, err := net.DialTimeout("tcp", target, 10*time.Second)
					if err != nil {
						_ = send(&protocol.FwdCloseMsg{Type: "fwd_close", StreamID: sid, Reason: err.Error()})
						return
					}
					mu.Lock()
					streams[sid] = nc
					mu.Unlock()
					pumpLocal(sid, nc)
				}(m.StreamID, target)
			}
		case protocol.MessageFwdData:
			var m protocol.FwdDataMsg
			if protocol.DecodeControl(frame, &m) == nil {
				mu.Lock()
				nc := streams[m.StreamID]
				mu.Unlock()
				if nc != nil {
					if data, err := base64.StdEncoding.DecodeString(m.Data); err == nil {
						_, _ = nc.Write(data)
					}
				}
			}
		case protocol.MessageFwdClose:
			var m protocol.FwdCloseMsg
			if protocol.DecodeControl(frame, &m) == nil {
				mu.Lock()
				if nc, ok := streams[m.StreamID]; ok {
					_ = nc.Close()
					delete(streams, m.StreamID)
				}
				mu.Unlock()
			}
		}
	}
}

// CallRPC invokes a typed RPC method on the connected HSSH host [PROTOCOL-008].
func (c *Client) CallRPC(method, rawParams string) (*protocol.RPCResponseMsg, error) {
	id := nextReqID()
	if err := c.sendControl(&protocol.RPCRequestMsg{
		Type:    "rpc_request",
		ID:      id,
		Version: protocol.Version,
		Method:  method,
		Params:  rawParams,
	}); err != nil {
		return nil, err
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	defer func() { _ = c.conn.ClearReadDeadline() }()
	for {
		raw, _, err := c.conn.ReadMessage()
		if err != nil {
			return nil, wsx.NormaliseClose(err)
		}
		frame, err := protocol.Decode(raw)
		if err != nil || frame.Op != protocol.MessageRPCResponse {
			continue
		}
		var resp protocol.RPCResponseMsg
		if err := protocol.DecodeControl(frame, &resp); err != nil {
			return nil, err
		}
		if resp.ID != id {
			continue
		}
		if !resp.OK {
			return &resp, fmt.Errorf("rpc %s: %s", resp.ErrorCode, resp.ErrorMsg)
		}
		return &resp, nil
	}
}

// SyncFileDelta performs wire-level block-delta sync against remotePath,
// transferring only changed blocks (falling back to atomic FilePut if the
// remote file does not exist yet). Returns total bytes, literal bytes sent,
// final SHA-256, and whether delta mode was used.
func (c *Client) SyncFileDelta(localPath, remotePath string) (totalBytes, sentBytes int64, sha string, usedDelta bool, err error) {
	fi, err := os.Stat(localPath)
	if err != nil {
		return 0, 0, "", false, err
	}
	if fi.IsDir() {
		return 0, 0, "", false, errors.New("fileops: sync expects a file path")
	}
	sigReply, sigErr := c.fileRPC(&protocol.FileRequestMsg{Op: "delta_sig", Path: remotePath})
	if sigErr != nil || sigReply.Delta == "" {
		n, s, putErr := c.FilePut(localPath, remotePath)
		return n, n, s, false, putErr
	}

	var basis []fileops.BlockSig
	if err := json.Unmarshal([]byte(sigReply.Delta), &basis); err != nil {
		n, s, putErr := c.FilePut(localPath, remotePath)
		return n, n, s, false, putErr
	}
	src, err := os.ReadFile(localPath)
	if err != nil {
		return 0, 0, "", false, err
	}
	plan := fileops.ComputeDelta(src, basis, fileops.DefaultBlockSize)
	for _, op := range plan.Ops {
		if op.CopyIndex < 0 {
			sentBytes += int64(len(op.Data))
		}
	}
	rawPlan, err := json.Marshal(plan)
	if err != nil {
		return 0, 0, "", false, err
	}
	if len(rawPlan)+256 > protocol.MaxControlFrame {
		n, s, putErr := c.FilePut(localPath, remotePath)
		return n, n, s, false, putErr
	}
	applyReply, err := c.fileRPC(&protocol.FileRequestMsg{
		Op:     "delta_apply",
		Path:   remotePath,
		Mode:   uint32(fi.Mode().Perm()),
		Delta:  string(rawPlan),
		SHA256: plan.SHA256,
	})
	if err != nil {
		return 0, 0, "", false, err
	}
	return int64(len(src)), sentBytes, applyReply.SHA256, true, nil
}

// KillSession terminates a remote session by full ID or unique prefix via RPC sessions.kill.
func (c *Client) KillSession(id string) error {
	raw, err := json.Marshal(map[string]string{"id": id})
	if err != nil {
		return err
	}
	_, err = c.CallRPC("sessions.kill", string(raw))
	return err
}

// FilePutDir recursively uploads localDir to remoteDir using fileops.WalkDir.
func (c *Client) FilePutDir(localDir, remoteDir string) (files int, bytes int64, err error) {
	entries, err := fileops.WalkDir(localDir)
	if err != nil {
		return 0, 0, err
	}
	if err := c.FileMkdir(remoteDir); err != nil {
		return 0, 0, err
	}
	for _, e := range entries {
		rpath := filepath.ToSlash(filepath.Join(remoteDir, e.Path))
		if e.IsDir {
			if err := c.FileMkdir(rpath); err != nil {
				return files, bytes, err
			}
			continue
		}
		lpath := filepath.Join(localDir, filepath.FromSlash(e.Path))
		n, _, err := c.FilePut(lpath, rpath)
		if err != nil {
			return files, bytes, err
		}
		files++
		bytes += n
	}
	return files, bytes, nil
}

// FileGetDir recursively downloads remoteDir into localDir.
func (c *Client) FileGetDir(remoteDir, localDir string) (files int, bytes int64, err error) {
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		return 0, 0, err
	}
	entries, err := c.FileList(remoteDir)
	if err != nil {
		return 0, 0, err
	}
	for _, e := range entries {
		if e.Name == "" || e.Name == "." || e.Name == ".." ||
			filepath.Base(e.Name) != e.Name ||
			strings.ContainsAny(e.Name, `/\`) {
			return files, bytes, fmt.Errorf("fileops: unsafe remote entry name %q", e.Name)
		}
		rpath := filepath.ToSlash(filepath.Join(remoteDir, e.Name))
		lpath := filepath.Join(localDir, e.Name)
		if e.IsDir {
			f, b, err := c.FileGetDir(rpath, lpath)
			files += f
			bytes += b
			if err != nil {
				return files, bytes, err
			}
			continue
		}
		n, _, err := c.FileGet(rpath, lpath)
		if err != nil {
			return files, bytes, err
		}
		files++
		bytes += n
	}
	return files, bytes, nil
}
