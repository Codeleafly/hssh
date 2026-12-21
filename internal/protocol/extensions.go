package protocol

// Extended HSSH/1.1 opcodes for real-SSH parity: remote command exec,
// file transfer / SFTP-like management, port forwarding, and host-key challenge.
const (
	// Auth challenge (server -> client before auth message).
	MessageAuthChallenge OpCode = 0x1B

	// Remote non-interactive command execution [CORE-003].
	MessageExecRequest OpCode = 0x40
	MessageExecStdout  OpCode = 0x41
	MessageExecStderr  OpCode = 0x42
	MessageExecExit    OpCode = 0x43
	MessageExecCancel  OpCode = 0x44

	// File transfer & SFTP-like operations [CORE-004 / CORE-005].
	MessageFileRequest OpCode = 0x50
	MessageFileReply   OpCode = 0x51
	MessageFileData    OpCode = 0x52

	// Multiplexed port forwarding streams [CORE-006 / PROTOCOL-001].
	MessageFwdOpen   OpCode = 0x60
	MessageFwdOpened OpCode = 0x61
	MessageFwdData   OpCode = 0x62
	MessageFwdClose  OpCode = 0x63

	// Typed RPC envelope [PROTOCOL-008].
	MessageRPCRequest  OpCode = 0x70
	MessageRPCResponse OpCode = 0x71
)

// Feature flags advertised in HelloMsg.Features [PROTOCOL-005].
const (
	FeatureExec      = "exec"
	FeatureFileOps   = "fileops"
	FeatureForward   = "forward"
	FeaturePubKey    = "pubkey"
	FeatureHostKey   = "hostkey"
	FeatureResume    = "resume"
	FeatureRPC       = "rpc"
	FeatureDeltaSync = "delta_sync"
)

func init() {
	ext := map[OpCode]string{
		MessageAuthChallenge: "auth_challenge",
		MessageExecRequest:   "exec_request",
		MessageExecStdout:    "exec_stdout",
		MessageExecStderr:    "exec_stderr",
		MessageExecExit:      "exec_exit",
		MessageExecCancel:    "exec_cancel",
		MessageFileRequest:   "file_request",
		MessageFileReply:     "file_reply",
		MessageFileData:      "file_data",
		MessageFwdOpen:       "fwd_open",
		MessageFwdOpened:     "fwd_opened",
		MessageFwdData:       "fwd_data",
		MessageFwdClose:      "fwd_close",
		MessageRPCRequest:    "rpc_request",
		MessageRPCResponse:   "rpc_response",
	}
	for k, v := range ext {
		opNames[k] = v
		opByName[v] = k
	}
}

// AuthChallengeMsg is sent by the server to advertise its host identity and a
// fresh one-time nonce for replay-protected Ed25519 pubkey auth.
type AuthChallengeMsg struct {
	Type            string `json:"type"` // "auth_challenge"
	HostKey         string `json:"host_key,omitempty"`
	HostFingerprint string `json:"host_fingerprint,omitempty"`
	Nonce           string `json:"nonce,omitempty"` // base64 32-byte random nonce
	Methods         []string `json:"methods,omitempty"`
}

// ExecRequestMsg asks the host to run a single non-interactive command.
type ExecRequestMsg struct {
	Type      string            `json:"type"` // "exec_request"
	ID        string            `json:"id"`
	Command   string            `json:"command"`
	Args      []string          `json:"args,omitempty"`
	Cwd       string            `json:"cwd,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	TimeoutMS int64             `json:"timeout_ms,omitempty"`
}

// ExecOutputMsg carries a chunk of stdout or stderr from a running exec.
type ExecOutputMsg struct {
	Type string `json:"type"` // "exec_stdout" | "exec_stderr"
	ID   string `json:"id"`
	Data string `json:"data"` // base64 raw bytes
}

// ExecExitMsg reports the final exit status of an exec request.
type ExecExitMsg struct {
	Type   string `json:"type"` // "exec_exit"
	ID     string `json:"id"`
	Code   int    `json:"code"`
	Error  string `json:"error,omitempty"`
	Signal string `json:"signal,omitempty"`
}

// ExecCancelMsg cancels a running exec request.
type ExecCancelMsg struct {
	Type string `json:"type"` // "exec_cancel"
	ID   string `json:"id"`
}

// FileRequestMsg describes a single SFTP-like or transfer operation.
// Op values: "list", "stat", "mkdir", "rm", "rename", "get_start", "put_start",
// "put_commit", "cancel", "delta_sig", "delta_apply".
type FileRequestMsg struct {
	Type   string `json:"type"` // "file_request"
	ID     string `json:"id"`
	Op     string `json:"op"`
	Path   string `json:"path,omitempty"`
	Target string `json:"target,omitempty"` // destination for rename/mv
	Size   int64  `json:"size,omitempty"`
	Mode   uint32 `json:"mode,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Delta  string `json:"delta,omitempty"` // JSON-encoded delta signatures/plan
}

// FileEntry describes a remote file or directory.
type FileEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	Mode    uint32 `json:"mode"`
	ModTime int64  `json:"mod_time"` // unix seconds
}

// FileReplyMsg is the server's reply to a FileRequestMsg.
type FileReplyMsg struct {
	Type    string      `json:"type"` // "file_reply"
	ID      string      `json:"id"`
	OK      bool        `json:"ok"`
	Error   string      `json:"error,omitempty"`
	Entries []FileEntry `json:"entries,omitempty"`
	Stat    *FileEntry  `json:"stat,omitempty"`
	Size    int64       `json:"size,omitempty"`
	Mode    uint32      `json:"mode,omitempty"`
	SHA256  string      `json:"sha256,omitempty"`
	Delta   string      `json:"delta,omitempty"` // JSON-encoded block signatures
}

// FileDataMsg carries a base64 chunk for upload/download streaming.
type FileDataMsg struct {
	Type   string `json:"type"` // "file_data"
	ID     string `json:"id"`
	Offset int64  `json:"offset"`
	Data   string `json:"data"`
	EOF    bool   `json:"eof,omitempty"`
}

// FwdOpenMsg opens a multiplexed TCP forwarding stream.
// Kind values: "direct-tcpip" (local/dynamic), "remote-listen", "remote-accept".
type FwdOpenMsg struct {
	Type     string `json:"type"` // "fwd_open"
	StreamID uint32 `json:"stream_id"`
	Kind     string `json:"kind"`
	Address  string `json:"address"` // host:port to dial or bind
}

// FwdOpenedMsg confirms or rejects a forwarding stream open.
type FwdOpenedMsg struct {
	Type     string `json:"type"` // "fwd_opened"
	StreamID uint32 `json:"stream_id"`
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	Address  string `json:"address,omitempty"` // actual bound address for remote-listen
}

// FwdDataMsg carries forwarded stream bytes (base64).
type FwdDataMsg struct {
	Type     string `json:"type"` // "fwd_data"
	StreamID uint32 `json:"stream_id"`
	Data     string `json:"data"`
}

// FwdCloseMsg closes a single multiplexed forwarding stream.
type FwdCloseMsg struct {
	Type     string `json:"type"` // "fwd_close"
	StreamID uint32 `json:"stream_id"`
	Reason   string `json:"reason,omitempty"`
}

// RPCRequestMsg carries a typed RPC call over HSSH [PROTOCOL-008].
type RPCRequestMsg struct {
	Type    string `json:"type"` // "rpc_request"
	ID      string `json:"id"`
	Version string `json:"version,omitempty"`
	Method  string `json:"method"`
	Params  string `json:"params,omitempty"` // raw JSON string
}

// RPCResponseMsg returns a structured RPC result or error.
type RPCResponseMsg struct {
	Type      string `json:"type"` // "rpc_response"
	ID        string `json:"id"`
	OK        bool   `json:"ok"`
	Result    string `json:"result,omitempty"` // raw JSON string
	ErrorCode string `json:"error_code,omitempty"`
	ErrorMsg  string `json:"error_msg,omitempty"`
}
