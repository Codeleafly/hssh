package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hssh/hssh/internal/fileops"
	"github.com/hssh/hssh/internal/logging"
	"github.com/hssh/hssh/internal/protocol"
	"github.com/hssh/hssh/internal/rbac"
	"github.com/hssh/hssh/internal/rpc"
	"github.com/hssh/hssh/internal/shell"
	"github.com/hssh/hssh/internal/wsx"
)

// errExtHandled tells runSession that a non-PTY extension loop (exec, fileops,
// or port forwarding) already completed cleanly on this connection.
var errExtHandled = errors.New("extension session handled")

// extState holds per-connection state for multiplexed uploads and forwards.
type extState struct {
	mu      sync.Mutex
	closed  bool
	actor   string
	uploads map[string]*pendingUpload
	cancels map[string]context.CancelFunc
	streams map[uint32]net.Conn
	rlisten map[uint32]net.Listener
	nextID  uint32
	store   *fileops.Store
	wmu     sync.Mutex
}

type pendingUpload struct {
	tmpPath  string
	finalAbs string
	file     *os.File
	mode     uint32
	wantSHA  string
	written  int64
}

func (e *extState) auditActor() string {
	if e != nil && e.actor != "" {
		return e.actor
	}
	return "unknown"
}

func newExtState(root string, maxUploadBytes int64, actor string) *extState {
	st, err := fileops.NewStore(root)
	if err != nil {
		st = &fileops.Store{Root: root, MaxFileBytes: fileops.DefaultMaxFileBytes}
	}
	if maxUploadBytes > 0 {
		st.MaxFileBytes = maxUploadBytes
	}
	return &extState{
		actor:   actor,
		uploads: make(map[string]*pendingUpload),
		cancels: make(map[string]context.CancelFunc),
		streams: make(map[uint32]net.Conn),
		rlisten: make(map[uint32]net.Listener),
		nextID:  100000,
		store:   st,
	}
}

func (e *extState) closeAll() {
	e.mu.Lock()
	e.closed = true
	for id, u := range e.uploads {
		_ = u.file.Close()
		_ = os.Remove(u.tmpPath)
		delete(e.uploads, id)
	}
	for id, cancel := range e.cancels {
		cancel()
		delete(e.cancels, id)
	}
	for id, nc := range e.streams {
		_ = nc.Close()
		delete(e.streams, id)
	}
	for id, ln := range e.rlisten {
		_ = ln.Close()
		delete(e.rlisten, id)
	}
	e.mu.Unlock()
}

func (h *Host) sendExt(conn *wsx.Conn, es *extState, msg any) error {
	b, err := protocol.EncodeControl(msg)
	if err != nil {
		return err
	}
	es.wmu.Lock()
	defer es.wmu.Unlock()
	return conn.WriteText(b)
}

func (h *Host) extRoot() string {
	if h.cfg.WorkDir != "" {
		return h.cfg.WorkDir
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return home
	}
	wd, _ := os.Getwd()
	return wd
}

// serveExtensionSession runs a non-PTY session for exec, fileops, or port
// forwarding starting from the already-read first frame.
func (h *Host) serveExtensionSession(conn *wsx.Conn, first protocol.Frame, actor string, log *logging.Logger) error {
	_ = conn.ClearReadDeadline()
	es := newExtState(h.extRoot(), h.cfg.MaxUploadSize, actor)
	defer es.closeAll()

	if err := h.handleExtFrame(conn, es, first, log); err != nil {
		return err
	}

	// For a single exec request, stay open to process cancels or additional
	// requests until the client closes the connection.
	for {
		raw, binary, err := conn.ReadMessage()
		if err != nil {
			return wsx.NormaliseClose(err)
		}
		if binary {
			continue
		}
		frame, err := protocol.Decode(raw)
		if err != nil {
			continue
		}
		if frame.Op == protocol.MessageDisconnect {
			return errExtHandled
		}
		if err := h.handleExtFrame(conn, es, frame, log); err != nil {
			log.Debug("ext frame error", logging.F("op", frame.Op.String()), logging.F("reason", err.Error()))
		}
	}
}

func (h *Host) handleExtFrame(conn *wsx.Conn, es *extState, frame protocol.Frame, log *logging.Logger) error {
	switch frame.Op {
	case protocol.MessageExecRequest:
		var msg protocol.ExecRequestMsg
		if err := protocol.DecodeControl(frame, &msg); err != nil {
			return err
		}
		go h.runExec(conn, es, &msg, log)
		return nil
	case protocol.MessageExecCancel:
		var msg protocol.ExecCancelMsg
		if err := protocol.DecodeControl(frame, &msg); err != nil {
			return err
		}
		es.mu.Lock()
		if cancel, ok := es.cancels[msg.ID]; ok {
			cancel()
		}
		es.mu.Unlock()
		return nil
	case protocol.MessageFileRequest:
		var msg protocol.FileRequestMsg
		if err := protocol.DecodeControl(frame, &msg); err != nil {
			return err
		}
		return h.handleFileRequest(conn, es, &msg)
	case protocol.MessageFileData:
		var msg protocol.FileDataMsg
		if err := protocol.DecodeControl(frame, &msg); err != nil {
			return err
		}
		return h.handleFileData(conn, es, &msg)
	case protocol.MessageFwdOpen:
		var msg protocol.FwdOpenMsg
		if err := protocol.DecodeControl(frame, &msg); err != nil {
			return err
		}
		go h.handleFwdOpen(conn, es, &msg, log)
		return nil
	case protocol.MessageFwdData:
		var msg protocol.FwdDataMsg
		if err := protocol.DecodeControl(frame, &msg); err != nil {
			return err
		}
		return h.handleFwdData(es, &msg)
	case protocol.MessageFwdClose:
		var msg protocol.FwdCloseMsg
		if err := protocol.DecodeControl(frame, &msg); err != nil {
			return err
		}
		es.mu.Lock()
		if nc, ok := es.streams[msg.StreamID]; ok {
			_ = nc.Close()
			delete(es.streams, msg.StreamID)
		}
		if ln, ok := es.rlisten[msg.StreamID]; ok {
			_ = ln.Close()
			delete(es.rlisten, msg.StreamID)
		}
		es.mu.Unlock()
		return nil
	case protocol.MessageRPCRequest:
		var msg protocol.RPCRequestMsg
		if err := protocol.DecodeControl(frame, &msg); err != nil {
			return err
		}
		go h.handleRPC(conn, es, &msg)
		return nil
	case protocol.MessagePing:
		var msg protocol.PingMsg
		_ = protocol.DecodeControl(frame, &msg)
		return h.sendExt(conn, es, &protocol.PongMsg{Type: "pong", Seq: msg.Seq, TS: nowMillis()})
	default:
		return fmt.Errorf("unexpected extension opcode %s", frame.Op)
	}
}

// runExec executes one non-interactive command with separate stdout/stderr
// streams, timeout, cancellation, and exact exit code reporting.
func (h *Host) runExec(conn *wsx.Conn, es *extState, req *protocol.ExecRequestMsg, log *logging.Logger) {
	if h.cfg.DisableExec {
		_ = h.sendExt(conn, es, &protocol.ExecExitMsg{Type: "exec_exit", ID: req.ID, Code: 126, Error: "remote exec is disabled on this host"})
		h.recordAudit("exec", es.auditActor(), req.Command, false)
		return
	}
	if err := h.rbac.Check(h.activeRole(), rbac.PermExec); err != nil {
		_ = h.sendExt(conn, es, &protocol.ExecExitMsg{Type: "exec_exit", ID: req.ID, Code: 126, Error: "exec denied in read-only mode"})
		h.recordAudit("exec", es.auditActor(), req.Command, false)
		return
	}
	if req.Command == "" {
		_ = h.sendExt(conn, es, &protocol.ExecExitMsg{Type: "exec_exit", ID: req.ID, Code: 1, Error: "empty command"})
		return
	}

	ctx := context.Background()
	var cancel context.CancelFunc
	if req.TimeoutMS > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	es.mu.Lock()
	if prev, ok := es.cancels[req.ID]; ok {
		prev()
	}
	es.cancels[req.ID] = cancel
	es.mu.Unlock()
	defer func() {
		cancel()
		es.mu.Lock()
		delete(es.cancels, req.ID)
		es.mu.Unlock()
	}()

	var cmd *exec.Cmd
	if len(req.Args) > 0 {
		cmd = exec.CommandContext(ctx, req.Command, req.Args...)
	} else {
		// Single command string: run via platform shell.
		sh := h.cfg.Shell
		if sh == "" {
			sh = defaultExecShell()
		}
		cmd = exec.CommandContext(ctx, sh, "-c", req.Command)
	}
	if req.Cwd != "" {
		dir, err := es.store.Resolve(req.Cwd)
		if err != nil {
			_ = h.sendExt(conn, es, &protocol.ExecExitMsg{Type: "exec_exit", ID: req.ID, Code: 1, Error: err.Error()})
			return
		}
		cmd.Dir = dir
	} else {
		cmd.Dir = h.extRoot()
	}
	safeEnv, rejectedEnv := shell.FilterClientEnv(req.Env)
	if len(rejectedEnv) > 0 {
		log.Warn("filtered disallowed client env keys from exec request",
			logging.F("id", req.ID),
			logging.F("keys", strings.Join(rejectedEnv, ",")))
	}
	if safeEnv == nil {
		safeEnv = make(map[string]string, 1)
	}
	safeEnv["PWD"] = cmd.Dir
	cmd.Env = shell.DefaultEnv(safeEnv)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = h.sendExt(conn, es, &protocol.ExecExitMsg{Type: "exec_exit", ID: req.ID, Code: 1, Error: err.Error()})
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = h.sendExt(conn, es, &protocol.ExecExitMsg{Type: "exec_exit", ID: req.ID, Code: 1, Error: err.Error()})
		return
	}

	if err := cmd.Start(); err != nil {
		_ = h.sendExt(conn, es, &protocol.ExecExitMsg{Type: "exec_exit", ID: req.ID, Code: 127, Error: err.Error()})
		return
	}

	var wg sync.WaitGroup
	streamPipe := func(r io.Reader, kind string) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				_ = h.sendExt(conn, es, &protocol.ExecOutputMsg{
					Type: kind,
					ID:   req.ID,
					Data: base64.StdEncoding.EncodeToString(buf[:n]),
				})
			}
			if rerr != nil {
				return
			}
		}
	}
	wg.Add(2)
	go streamPipe(stdout, "exec_stdout")
	go streamPipe(stderr, "exec_stderr")
	wg.Wait()

	waitErr := cmd.Wait()
	res := &protocol.ExecExitMsg{Type: "exec_exit", ID: req.ID, Code: 0}
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			res.Code = ee.ExitCode()
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				res.Signal = ws.Signal().String()
			}
		} else {
			res.Code = 1
			res.Error = waitErr.Error()
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		res.Error = "command timed out"
	} else if ctx.Err() == context.Canceled && res.Error == "" {
		res.Error = "command cancelled"
	}
	log.Debug("exec completed", logging.F("id", req.ID), logging.F("code", res.Code))
	h.recordAudit("exec", es.auditActor(), req.Command, res.Code == 0)
	_ = h.sendExt(conn, es, res)
}

func (h *Host) handleRPC(conn *wsx.Conn, es *extState, msg *protocol.RPCRequestMsg) {
	req := rpc.Request{
		ID:      msg.ID,
		Version: msg.Version,
		Method:  msg.Method,
	}
	if msg.Params != "" {
		req.Params = json.RawMessage(msg.Params)
	}
	resp := h.rpcReg.Dispatch(withRPCActor(context.Background(), es.auditActor()), req)
	h.recordAudit("rpc", es.auditActor(), msg.Method, resp.OK)
	out := &protocol.RPCResponseMsg{
		Type:   "rpc_response",
		ID:     resp.ID,
		OK:     resp.OK,
		Result: string(resp.Result),
	}
	if resp.Error != nil {
		out.ErrorCode = resp.Error.Code
		out.ErrorMsg = resp.Error.Message
	}
	_ = h.sendExt(conn, es, out)
}

func defaultExecShell() string {
	for _, s := range []string{"/bin/sh", "/usr/bin/sh", "/data/data/com.termux/files/usr/bin/sh"} {
		if _, err := os.Stat(s); err == nil {
			return s
		}
	}
	return "sh"
}

func (h *Host) handleFileRequest(conn *wsx.Conn, es *extState, req *protocol.FileRequestMsg) error {
	reply := &protocol.FileReplyMsg{Type: "file_reply", ID: req.ID, OK: true}
	if h.cfg.DisableFileOps {
		reply.OK, reply.Error = false, "file operations are disabled on this host"
		return h.sendExt(conn, es, reply)
	}
	isWriteOp := req.Op == "mkdir" || req.Op == "rm" || req.Op == "rename" || req.Op == "put_start" || req.Op == "put_commit" || req.Op == "delta_apply"
	if isWriteOp {
		if err := h.rbac.Check(h.activeRole(), rbac.PermFileWrite); err != nil {
			reply.OK, reply.Error = false, "file write denied in read-only mode"
			h.recordAudit("file_"+req.Op, es.auditActor(), req.Path, false)
			return h.sendExt(conn, es, reply)
		}
	} else if err := h.rbac.Check(h.activeRole(), rbac.PermFileRead); err != nil {
		reply.OK, reply.Error = false, "file read denied"
		return h.sendExt(conn, es, reply)
	}
	switch req.Op {
	case "list":
		entries, err := es.store.List(req.Path)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
		} else {
			reply.Entries = entries
		}
		return h.sendExt(conn, es, reply)

	case "stat":
		st, err := es.store.Stat(req.Path)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
		} else {
			reply.Stat = st
		}
		return h.sendExt(conn, es, reply)

	case "mkdir":
		if err := es.store.Mkdir(req.Path); err != nil {
			reply.OK, reply.Error = false, err.Error()
		}
		h.recordAudit("file_mkdir", es.auditActor(), req.Path, reply.OK)
		return h.sendExt(conn, es, reply)

	case "rm":
		if err := es.store.Remove(req.Path); err != nil {
			reply.OK, reply.Error = false, err.Error()
		}
		h.recordAudit("file_rm", es.auditActor(), req.Path, reply.OK)
		return h.sendExt(conn, es, reply)

	case "rename":
		if err := es.store.Rename(req.Path, req.Target); err != nil {
			reply.OK, reply.Error = false, err.Error()
		}
		h.recordAudit("file_rename", es.auditActor(), req.Path+"->"+req.Target, reply.OK)
		return h.sendExt(conn, es, reply)

	case "get_start":
		abs, err := es.store.Resolve(req.Path)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		fi, err := os.Stat(abs)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		if fi.IsDir() {
			reply.OK, reply.Error = false, "cannot download a directory with get"
			return h.sendExt(conn, es, reply)
		}
		if fi.Size() > es.store.MaxFileBytes {
			reply.OK, reply.Error = false, fileops.ErrTooLarge.Error()
			return h.sendExt(conn, es, reply)
		}
		sha, size, err := fileops.FileSHA256(abs)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		reply.Size = size
		reply.Mode = uint32(fi.Mode().Perm())
		reply.SHA256 = sha
		if err := h.sendExt(conn, es, reply); err != nil {
			return err
		}
		go h.streamFileDownload(conn, es, req.ID, abs)
		return nil

	case "put_start":
		if req.Size > es.store.MaxFileBytes {
			reply.OK, reply.Error = false, fileops.ErrTooLarge.Error()
			return h.sendExt(conn, es, reply)
		}
		es.mu.Lock()
		_, dup := es.uploads[req.ID]
		es.mu.Unlock()
		if dup {
			reply.OK, reply.Error = false, "upload id already active"
			return h.sendExt(conn, es, reply)
		}
		finalAbs, tmp, err := es.store.CreateTempForUpload(req.Path)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		es.mu.Lock()
		if _, exists := es.uploads[req.ID]; exists {
			es.mu.Unlock()
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			reply.OK, reply.Error = false, "upload id already active"
			return h.sendExt(conn, es, reply)
		}
		es.uploads[req.ID] = &pendingUpload{
			tmpPath:  tmp.Name(),
			finalAbs: finalAbs,
			file:     tmp,
			mode:     req.Mode,
			wantSHA:  req.SHA256,
		}
		es.mu.Unlock()
		return h.sendExt(conn, es, reply)

	case "put_commit":
		es.mu.Lock()
		u, ok := es.uploads[req.ID]
		if ok {
			delete(es.uploads, req.ID)
		}
		es.mu.Unlock()
		if !ok {
			reply.OK, reply.Error = false, "no pending upload for id"
			return h.sendExt(conn, es, reply)
		}
		_ = u.file.Close()
		sha, err := fileops.CommitTemp(u.tmpPath, u.finalAbs, u.wantSHA, u.mode)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
		} else {
			reply.SHA256 = sha
			reply.Size = u.written
		}
		h.recordAudit("file_put", es.auditActor(), u.finalAbs, reply.OK)
		return h.sendExt(conn, es, reply)

	case "cancel":
		es.mu.Lock()
		if u, ok := es.uploads[req.ID]; ok {
			_ = u.file.Close()
			_ = os.Remove(u.tmpPath)
			delete(es.uploads, req.ID)
		}
		es.mu.Unlock()
		return h.sendExt(conn, es, reply)

	case "delta_sig":
		abs, err := es.store.Resolve(req.Path)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		fi, err := os.Stat(abs)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		if fi.IsDir() {
			reply.OK, reply.Error = false, "cannot compute delta signatures for a directory"
			return h.sendExt(conn, es, reply)
		}
		if fi.Size() > es.store.MaxFileBytes {
			reply.OK, reply.Error = false, fileops.ErrTooLarge.Error()
			return h.sendExt(conn, es, reply)
		}
		f, err := os.Open(abs)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		sigs, err := fileops.ComputeSignatures(f, fileops.DefaultBlockSize)
		_ = f.Close()
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		raw, err := json.Marshal(sigs)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		reply.Delta = string(raw)
		return h.sendExt(conn, es, reply)

	case "delta_apply":
		var plan fileops.DeltaPlan
		if err := json.Unmarshal([]byte(req.Delta), &plan); err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		planSHA := strings.TrimSpace(plan.SHA256)
		reqSHA := strings.TrimSpace(req.SHA256)
		if planSHA == "" {
			reply.OK, reply.Error = false, "delta plan missing required sha256"
			return h.sendExt(conn, es, reply)
		}
		if reqSHA != "" && !strings.EqualFold(planSHA, reqSHA) {
			reply.OK, reply.Error = false, "delta plan sha256 does not match request sha256"
			return h.sendExt(conn, es, reply)
		}
		abs, err := es.store.Resolve(req.Path)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		fi, err := os.Stat(abs)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		if fi.IsDir() {
			reply.OK, reply.Error = false, "cannot apply delta to a directory"
			return h.sendExt(conn, es, reply)
		}
		if fi.Size() > es.store.MaxFileBytes {
			reply.OK, reply.Error = false, fileops.ErrTooLarge.Error()
			return h.sendExt(conn, es, reply)
		}
		finalAbs, tmp, err := es.store.CreateTempForUpload(req.Path)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
			return h.sendExt(conn, es, reply)
		}
		written, _, derr := fileops.ApplyDeltaFile(abs, tmp, plan, es.store.MaxFileBytes)
		_ = tmp.Close()
		if derr != nil {
			_ = os.Remove(tmp.Name())
			reply.OK, reply.Error = false, derr.Error()
			return h.sendExt(conn, es, reply)
		}
		sha, err := fileops.CommitTemp(tmp.Name(), finalAbs, planSHA, req.Mode)
		if err != nil {
			reply.OK, reply.Error = false, err.Error()
		} else {
			reply.SHA256 = sha
			reply.Size = written
			h.recordAudit("delta_sync", es.auditActor(), req.Path, true)
		}
		return h.sendExt(conn, es, reply)

	default:
		reply.OK, reply.Error = false, "unsupported file op: "+req.Op
		return h.sendExt(conn, es, reply)
	}
}

func (h *Host) streamFileDownload(conn *wsx.Conn, es *extState, id, abs string) {
	f, err := os.Open(abs)
	if err != nil {
		_ = h.sendExt(conn, es, &protocol.FileDataMsg{Type: "file_data", ID: id, EOF: true})
		return
	}
	defer f.Close()

	buf := make([]byte, fileops.DefaultChunkSize)
	var offset int64
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			chunk := base64.StdEncoding.EncodeToString(buf[:n])
			if err := h.sendExt(conn, es, &protocol.FileDataMsg{
				Type:   "file_data",
				ID:     id,
				Offset: offset,
				Data:   chunk,
				EOF:    rerr == io.EOF,
			}); err != nil {
				return
			}
			offset += int64(n)
		}
		if rerr != nil {
			if n == 0 {
				_ = h.sendExt(conn, es, &protocol.FileDataMsg{Type: "file_data", ID: id, Offset: offset, EOF: true})
			}
			return
		}
	}
}

func (h *Host) handleFileData(conn *wsx.Conn, es *extState, msg *protocol.FileDataMsg) error {
	es.mu.Lock()
	u, ok := es.uploads[msg.ID]
	es.mu.Unlock()
	if !ok {
		return errors.New("unknown upload id")
	}
	data, err := base64.StdEncoding.DecodeString(msg.Data)
	if err != nil {
		return err
	}
	if u.written+int64(len(data)) > es.store.MaxFileBytes {
		es.mu.Lock()
		delete(es.uploads, msg.ID)
		es.mu.Unlock()
		_ = u.file.Close()
		_ = os.Remove(u.tmpPath)
		return fileops.ErrTooLarge
	}
	if len(data) > 0 {
		n, err := u.file.Write(data)
		if err != nil {
			es.mu.Lock()
			delete(es.uploads, msg.ID)
			es.mu.Unlock()
			_ = u.file.Close()
			_ = os.Remove(u.tmpPath)
			return err
		}
		u.written += int64(n)
	}
	return nil
}

func (h *Host) handleFwdOpen(conn *wsx.Conn, es *extState, msg *protocol.FwdOpenMsg, log *logging.Logger) {
	if h.cfg.DisableForward {
		_ = h.sendExt(conn, es, &protocol.FwdOpenedMsg{
			Type: "fwd_opened", StreamID: msg.StreamID, OK: false, Error: "port forwarding is disabled on this host",
		})
		h.recordAudit("forward", es.auditActor(), msg.Address, false)
		return
	}
	if err := h.rbac.Check(h.activeRole(), rbac.PermForward); err != nil {
		_ = h.sendExt(conn, es, &protocol.FwdOpenedMsg{
			Type: "fwd_opened", StreamID: msg.StreamID, OK: false, Error: "port forwarding denied in read-only mode",
		})
		h.recordAudit("forward", es.auditActor(), msg.Address, false)
		return
	}
	switch msg.Kind {
	case "direct-tcpip":
		nc, err := net.DialTimeout("tcp", msg.Address, 10*time.Second)
		if err != nil {
			_ = h.sendExt(conn, es, &protocol.FwdOpenedMsg{
				Type: "fwd_opened", StreamID: msg.StreamID, OK: false, Error: err.Error(),
			})
			return
		}
		es.mu.Lock()
		if es.closed {
			es.mu.Unlock()
			_ = nc.Close()
			return
		}
		es.streams[msg.StreamID] = nc
		es.mu.Unlock()
		_ = h.sendExt(conn, es, &protocol.FwdOpenedMsg{
			Type: "fwd_opened", StreamID: msg.StreamID, OK: true, Address: nc.RemoteAddr().String(),
		})
		h.pumpFwdConn(conn, es, msg.StreamID, nc)

	case "remote-listen":
		ln, err := net.Listen("tcp", msg.Address)
		if err != nil {
			_ = h.sendExt(conn, es, &protocol.FwdOpenedMsg{
				Type: "fwd_opened", StreamID: msg.StreamID, OK: false, Error: err.Error(),
			})
			return
		}
		es.mu.Lock()
		if es.closed {
			es.mu.Unlock()
			_ = ln.Close()
			return
		}
		es.rlisten[msg.StreamID] = ln
		es.mu.Unlock()
		_ = h.sendExt(conn, es, &protocol.FwdOpenedMsg{
			Type: "fwd_opened", StreamID: msg.StreamID, OK: true, Address: ln.Addr().String(),
		})
		log.Info("remote forward listening", logging.F("addr", ln.Addr().String()))
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			es.mu.Lock()
			es.nextID++
			sid := es.nextID
			es.streams[sid] = nc
			es.mu.Unlock()
			_ = h.sendExt(conn, es, &protocol.FwdOpenMsg{
				Type: "fwd_open", StreamID: sid, Kind: "remote-accept", Address: ln.Addr().String(),
			})
			go h.pumpFwdConn(conn, es, sid, nc)
		}

	default:
		_ = h.sendExt(conn, es, &protocol.FwdOpenedMsg{
			Type: "fwd_opened", StreamID: msg.StreamID, OK: false, Error: "unsupported forward kind",
		})
	}
}

func (h *Host) pumpFwdConn(conn *wsx.Conn, es *extState, sid uint32, nc net.Conn) {
	defer func() {
		_ = nc.Close()
		es.mu.Lock()
		delete(es.streams, sid)
		es.mu.Unlock()
		_ = h.sendExt(conn, es, &protocol.FwdCloseMsg{Type: "fwd_close", StreamID: sid})
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := nc.Read(buf)
		if n > 0 {
			if werr := h.sendExt(conn, es, &protocol.FwdDataMsg{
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

func (h *Host) handleFwdData(es *extState, msg *protocol.FwdDataMsg) error {
	es.mu.Lock()
	nc, ok := es.streams[msg.StreamID]
	es.mu.Unlock()
	if !ok {
		return errors.New("unknown stream id")
	}
	data, err := base64.StdEncoding.DecodeString(msg.Data)
	if err != nil {
		return err
	}
	_, err = nc.Write(data)
	return err
}
