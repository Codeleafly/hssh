# HSSH — a pure-Go remote terminal & SSH-parity toolkit over HTTP/WebSocket

> **HSSH v1.0.1** — **100% Go standard library**, **zero external dependencies**, **zero CGO/C++**.
> Fast builds, single static binary, real PTY sessions, Ed25519 keys, remote exec, SFTP-like file ops & delta sync, port forwarding (`-L`/`-R`/`-D` SOCKS5), typed RPC, audit hash chain, session recording, and a self-contained status dashboard.

HSSH is an SSH-like remote terminal written entirely in pure Go. The primary
transport is **HTTP handshake + RFC 6455 WebSocket** (with an optional native
length-prefixed TCP/TLS listener via `--tcp-addr`), and the host runs a **real
shell inside a real PTY** (native POSIX PTY on Linux/Android/macOS/BSD, ConPTY
on Windows). The client never emulates a terminal — it puts the local tty into
raw mode and passes bytes through, so `vim`, `top`, colours and UTF-8 work
exactly as they would over SSH.

```text
┌──────────┐   HTTP GET /health (discovery)       ┌──────────┐
│  hssh    │ ───────────────────────────────────▶ │  hssh    │
│ connect  │   WebSocket /connect (hssh.v1)       │  host    │
│ (client) │ ◀═══════════════════════════════════ │ (server) │
└──────────┘   binary frames = PTY bytes          └──────────┘
               text frames   = JSON control            │ PTY
                                                       ▼ real shell
```

## Highlights (v1.0.1)

- **Zero external dependencies & zero CGO:** `go list -m all` contains only `github.com/hssh/hssh`. Self-contained RFC 6455 WebSocket (`internal/wsx`), pure-Go cross-platform PTY backends (`internal/pty`), and pure-Go terminal raw mode / `ReadPassword` / window size (`internal/terminal`).
- **Real PTY + real shell:** `bash`/`zsh`/`fish`/`ash`/`dash`/`sh` auto-detected (Windows: `pwsh`/`powershell`/`%COMSPEC%`), override with `--shell` or `HSSH_SHELL`. No pipe fallback — unsupported platforms fail fast.
- **Auth & Host Identity:** Password, token, or Ed25519 public-key challenge-response (`--authorized-keys`, `--identity`, `hssh keygen`), `known_hosts` TOFU/strict checking (`--strict-host-key`, `@revoked` support), TLS (`https`/`wss`), plaintext credential refusal on both ends (WS and native TCP).
- **Remote Execution & File Operations:** Non-interactive `hssh exec` (separate stdout/stderr, exit code, cancel/timeout), root-confined SFTP-like commands (`ls`, `stat`, `mkdir`, `rm`, `mv`, `get`, `put`, `cp [-r]`, `sync` block-delta sync, interactive `sftp`), SHA-256 transfer verification.
- **Port Forwarding & SOCKS5:** `hssh forward` with repeatable `-L` (local), `-R` (remote), and `-D` (dynamic RFC 1928 SOCKS5) rules.
- **Resilience & Observability:** Session resume (`--allow-resume` + `--session=<id>`), `--auto-reconnect` with exponential backoff + jitter + network-change detection, asciinema v2 recording with SHA-256 integrity footer (`--record` + `hssh replay-verify`), tamper-evident SHA-256 hash-chained audit log (`--audit-log` + `hssh audit-verify`), typed RPC (`hssh rpc`, `hssh kill`, `hssh info`), connection diagnostics (`hssh diag`), runtime metrics (`/metrics`, `/api/metrics`), and self-contained `/dashboard`.
- **Policy & Hardening:** Fail-closed RBAC (`--readonly`), per-IP token-bucket rate limiting (`--rate-limit`), subsystem toggles (`--disable-exec`, `--disable-fileops`, `--disable-forward`), upload/download cap (`--max-upload-size`), strict flag/JSON validation, and secret-redacting structured logs.
- **Hybrid Post-Quantum Ready:** Pure-Go `internal/pqkex` package combining X25519 + ML-KEM-768 (`crypto/ecdh` + `crypto/mlkem`).

## Install

Requires Go `1.27.1+` (`go.mod`). Zero external modules are downloaded.

```bash
git clone https://github.com/Codeleafly/hssh.git hssh
cd hssh
go build -o bin/hssh ./cmd/hssh
```

Verify zero external dependencies:

```bash
go list -m all
# Output: github.com/hssh/hssh
```

## Quickstart (localhost lab)

Terminal 1 — start the host:

```bash
./bin/hssh host --port 8080 --allow-unauthenticated
```

Terminal 2 — connect:

```bash
./bin/hssh connect=http://127.0.0.1:8080
```

Inside an interactive session `Ctrl+C`/`Ctrl+D` go to the **remote** shell.
Disconnect cleanly with `Ctrl+]` or `~.` typed at the start of a line.
Additional OpenSSH-style line-start escapes: `~?` (help), `~#` (list forwards), `~^Z` (suspend notice), `~~` (send literal `~`).
Window resizes are forwarded automatically.

## CLI Commands

| Command | Summary |
|---|---|
| `hssh host` (alias: `serve`) | Start an HSSH host serving real PTY shells, exec, fileops, forwarding, RPC, metrics, and dashboard |
| `hssh connect <target>` | Open an interactive remote PTY shell (`connect=<url>` also supported) |
| `hssh sessions [target]` | List live terminal sessions (default `http://localhost:8080`) |
| `hssh kill <target> <session-id>` | Terminate a remote session by full ID or unique prefix via RPC `sessions.kill` |
| `hssh info <target>` | Show host status, host key fingerprint, auth used, RPC `system.info`, and `/api/metrics` (credentials sent only over HTTPS or loopback HTTP) |
| `hssh diag <target>` | Run connection diagnostics: DNS, TCP RTT, TLS cert/version, `/health` + WS handshake latency, host key fp |
| `hssh exec <target> <cmd...>` | Run a non-interactive remote command with separate stdout/stderr and exit code (`--cwd`, `--exec-timeout`; remote flags like `ls -la` work without `--`) |
| `hssh ls <target> [remote-path]` | List a remote directory |
| `hssh stat <target> <remote-path>` | Show metadata for a remote file or directory |
| `hssh mkdir <target> <remote-path>` | Create a remote directory (including parents) |
| `hssh rm <target> <remote-path>` | Remove a remote file or directory (refuses to delete root) |
| `hssh mv <target> <src> <dst>` | Move or rename a remote file or directory |
| `hssh get <target> <remote> [local]` | Download a file atomically with SHA-256 verification |
| `hssh put <target> <local> <remote>` | Upload a file atomically with SHA-256 verification |
| `hssh cp [-r] <src> <dst>` | SCP-style copy (`target:path`, supports recursive `-r` directory transfer) |
| `hssh sync <target> <local> <remote>` | Wire-level 16 KiB block-delta sync (falls back to full `put` for new files) |
| `hssh sftp <target> [remote-dir]` | Interactive SFTP-like remote file browser (`ls`, `cd`, `pwd`, `stat`, `mkdir`, `rm`, `mv`, `get`, `put`) |
| `hssh forward <target> [rules]` | Local (`-L`), remote (`-R`), and dynamic SOCKS5 (`-D`) port forwarding (repeatable) |
| `hssh rpc <target> <method> [json]` | Invoke a typed RPC method (`system.info`, `sessions.list`, `sessions.kill`, `audit.verify`) |
| `hssh keygen [--file] [--comment]` | Generate an Ed25519 keypair (default `~/.hssh/id_ed25519` + `.pub`) |
| `hssh known-hosts [--file] <cmd>` | Manage `known_hosts` (`list`, `add <host> <fp>`, `rm <host>`, `revoke <host> <fp>`) |
| `hssh config [--file] <cmd>` | Inspect `~/.hssh/config` aliases (`list`, `show <alias>`) |
| `hssh profile [--file] <cmd>` | Manage saved connection profiles in `~/.hssh/profiles.json` (`list`, `show`, `add`, `rm`) |
| `hssh audit-verify [file]` | Verify the SHA-256 hash chain of an audit JSONL log (default `~/.hssh/audit.jsonl`) |
| `hssh replay-verify <file>` | Verify the SHA-256 integrity footer of an asciinema v2 session recording |
| `hssh token` | Print a cryptographically strong random token for `--token` |
| `hssh version` | Print version, protocol, WebSocket subprotocol, Go version, and PTY backend |
| `hssh help` | Print complete CLI reference |

## `hssh host` Flags

```bash
./bin/hssh host --port 8080 --allow-unauthenticated
./bin/hssh host --port 8443 --tls-cert server.crt --tls-key server.key --password 's3cret'
./bin/hssh host --port 8443 --tls-cert server.crt --tls-key server.key --token "$(./bin/hssh token)"
```

| Flag | Default | Meaning |
|---|---|---|
| `--host` | `0.0.0.0` | Bind address |
| `--port` / `-p` | `8080` | Listen port |
| `--shell` / `-s` | auto | Shell to run: `HSSH_SHELL` → `$SHELL` → platform candidates |
| `--workdir` / `-w` | home | Initial working directory and root confinement boundary for file ops |
| `--password` / `-k` | — | Require a password (client must use `https`/`wss`) |
| `--token` / `-t` | — | Require a token (client must use `https`/`wss`) |
| `--tls-cert` / `--tls-key` | — | Serve HTTPS/WSS (and TLS on `--tcp-addr`; must be given together) |
| `--allow-unauthenticated` | false | Skip the no-auth confirmation prompt |
| `--allow-resume` | false | Let clients reattach with `--session=<id>` |
| `--per-session-cwd` | false | Private working directory per session under `~/.hssh/sessions/<id>` |
| `--max-sessions` | `0` (unlimited) | Reject new sessions above this count |
| `--idle-timeout` | off | Close sessions with no input (e.g. `30m`, `90s`, or bare seconds) |
| `--session-timeout` | off | Absolute max session lifetime from creation (e.g. `2h`) |
| `--heartbeat` | `30s` | Keepalive interval |
| `--output-buffer` | `4M` | Per-session output queue ceiling (`512K`, `2M`, `4MiB`, `1G`) |
| `--tcp-addr` | — | Optional native framed TCP/TLS listener address (e.g. `127.0.0.1:9090`) |
| `--authorized-keys` | `~/.hssh/authorized_keys` | Authorized Ed25519 client public keys file |
| `--host-key` | `~/.hssh/host_ed25519_key` | Ed25519 host identity private key (auto-created if missing) |
| `--audit-log` | `~/.hssh/audit.jsonl` | Append-only SHA-256 hash-chained JSONL audit log |
| `--readonly` | false | Enforce RBAC `readonly` role (blocks shell, exec, file writes, forward, kill) |
| `--enable-metrics` | false | Allow unauthenticated remote access to `/metrics`, `/api/metrics`, and `/dashboard` |
| `--disable-exec` | false | Disable remote command execution (`hssh exec`) |
| `--disable-fileops` | false | Disable file operations and transfers |
| `--disable-forward` | false | Disable local/remote/dynamic port forwarding |
| `--max-upload-size` | `512M` | Maximum single-file upload/download/delta size |
| `--rate-limit` | `0` (off) | Per-IP connection/auth token-bucket limit per minute |
| `--public` / `--tunnel` | `local` | Public tunnel: `local` \| `cloudflare` \| `ngrok` \| `localtunnel` \| `bore` \| `zrok` |
| `--tunnel-token` | — | API token for providers that need one (flag > `HSSH_TUNNEL_TOKEN` > file) |
| `--log-level` | `info` | `debug`, `info`, `warn`, `error`, `off` |
| `--quiet` / `-q` | false | Silence logs (`--log-level=off`) |
| `--no-color` | false | Disable colour output (also `NO_COLOR`, `HSSH_ASCII=1`) |
| `--generate-token` | — | Print a strong token and exit (same as `hssh token`) |

Running without auth prints a warning and asks for confirmation unless
`--allow-unauthenticated` is given. Precedence is flags > `HSSH_PASSWORD` /
`HSSH_TOKEN` env > JSON file > defaults, and the confirmation runs after the
file merge so a file cannot silently downgrade auth.

## `hssh connect` & Client Flags

```bash
./bin/hssh connect http://127.0.0.1:8080
./bin/hssh connect=https://example.com:8443 --password 's3cret'
./bin/hssh connect my-profile --identity ~/.hssh/id_ed25519 --strict-host-key=yes
./bin/hssh connect https://example.com:8443 --session <id> --record session.cast
```

| Flag | Meaning |
|---|---|
| `--password` / `-k`, `--token` / `-t` | Credential (only sent over `https`/`wss`; never sent to an `AuthNone` host) |
| `--ca` / `-c` | PEM bundle to verify the server certificate |
| `--identity` / `-i` | Ed25519 private key for challenge-response pubkey auth (default `~/.hssh/id_ed25519`) |
| `--strict-host-key` | `known_hosts` policy: `yes`, `accept-new` (default), or `no` |
| `--record` | Record session to asciinema v2 JSONL file with trailing SHA-256 integrity footer |
| `--auto-reconnect` | Retry initial connection using exponential backoff with jitter & network-change detection |
| `--insecure` / `-n` | Skip TLS certificate verification (lab only) |
| `--disconnect-key` | Custom escape sequence (`0x1d`, `C-]`, `~.`, `1b 5b`); defaults `Ctrl+]` and `~.` |
| `--session` | Reattach to a live session (host needs `--allow-resume`; `connect` only) |
| `--cwd` | Start in this **server** directory (default: host working dir; `connect` only) |
| `--timeout` | Connection timeout (default `15s`; bare seconds accepted) |
| `--term` | Override `TERM` sent to the server (default: `$TERM` or `xterm-256color`) |
| `--url` / `--server` | Alternate spellings for the target URL |
| `--no-status` | Skip the connection banner |
| `--log-level` (default `warn`), `--quiet` / `-q`, `--no-color` | Client log verbosity and color |

Command-specific flags:
- `hssh exec`: `--cwd`, `--exec-timeout`
- `hssh cp`: `-r` / `--recursive`
- `hssh forward`: `-L` / `--local`, `-R` / `--remote`, `-D` / `--dynamic` (all repeatable)
- `hssh keygen`: `--file`, `--comment`
- `hssh known-hosts`, `hssh config`, `hssh profile`: `--file`
- `hssh profile add`: `--ca`, `--identity`, `--cwd`, `--term`, `--strict-host-key`, `--desc`

### Target resolution & aliases

Any client command accepts:
1. Saved profile name from `~/.hssh/profiles.json` (`hssh profile add ...`)
2. Alias/wildcard block from `~/.hssh/config` (OpenSSH-style `Host`, `HostName`, `URL`, `Port`, `TLS`, `IdentityFile`, `CAFile`, `Term`, `Cwd`, `StrictHostKeyChecking`, `LocalForward`, `RemoteForward`, `DynamicForward`)
3. Explicit URL (`http://`, `https://`, `ws://`, `wss://`, `hssh://`, or `host:port`)

## Working Directory & Live OSC 7 Tracking

- Default is the server user's home directory (or host `--workdir`).
- Client `--cwd` requests a server directory (relative paths resolve against host `--workdir`; missing dirs or `--cwd` against `--per-session-cwd` fail fast).
- `hssh sessions` shows the live `CWD` column. Shells emitting OSC 7 update it on every `cd`:

```bash
# bash (~/.bashrc)
PROMPT_COMMAND='printf "\e]7;file://localhost%s\e\\" "$PWD";'"$PROMPT_COMMAND"
# zsh (~/.zshrc)
precmd() { printf '\e]7;file://localhost%s\e\\' "$PWD"; }
# fish (~/.config/fish/config.fish)
function __hssh_osc7 --on-variable PWD
  printf '\e]7;file://localhost%s\e\\' "$PWD"
end
```

## HTTP Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /` | Friendly JSON index and usage hint (never lists sessions) |
| `GET /health` (alias `/version`, `/api/status`) | Discovery JSON: `name`, `version`, `protocol`, `websocket`, `tls`, `auth`, `uptime_seconds`, `endpoints` |
| `GET /connect` | WebSocket upgrade endpoint (subprotocol `hssh.v1`, validated before hijack) |
| `GET /metrics` (alias `/api/metrics`) | Runtime JSON metrics (gated by host auth over TLS/loopback, loopback-only when auth is `none`/`pubkey`, or public with `--enable-metrics`) |
| `GET /dashboard` | Self-contained HTML status dashboard (strict CSP, safe DOM rendering via `textContent`; same auth/loopback gating as `/metrics`) |

## Environment Variables

| Variable | Meaning |
|---|---|
| `HSSH_PASSWORD` / `HSSH_TOKEN` | Credential for host or client (flag > env > file) |
| `HSSH_SHELL` | Override shell auto-detection |
| `HSSH_CONFIG` | Path to a JSON host config file (else `./hssh.json`, `~/.hssh/host.json`, `~/.hssh/config.json`, `~/.config/hssh/host.json`) |
| `HSSH_DIR` | Override the single HSSH home directory (default `~/.hssh`) |
| `HSSH_LOG_FORMAT=json` | Structured JSON logs |
| `NO_COLOR` / `--no-color` | Disable colour output |
| `HSSH_ASCII=1` | Force ASCII glyphs (no box-drawing/Unicode) |
| `TERM` / `COLORFGBG` | Sent during `terminal_start` (`TERM` validated to `[A-Za-z0-9-_.]`, max 64) |
| `HSSH_SESSION`, `HSSH_CLIENT` | Set by the server inside each remote shell |
| `HSSH_PUBLIC` / `HSSH_TUNNEL` | Public tunnel provider (default `local`) |
| `HSSH_TUNNEL_TOKEN` | API token for tunnel providers (`NGROK_AUTHTOKEN`, `CLOUDFLARE_API_TOKEN`, `ZROK_TOKEN` also checked) |

JSON host config keys: `host`, `port`, `shell`, `workdir`, `password`, `token`,
`auth`, `tls_cert`, `tls_key`, `max_sessions`, `per_session_cwd`,
`allow_resume`, `allow_unauthenticated`, `output_buffer`, `max_frame_size`,
`log_level`, `idle_timeout`, `session_timeout`, `heartbeat`, `public`/`tunnel`,
`tunnel_token`/`public_token`, `tcp_addr`, `authorized_keys`, `host_key`,
`audit_log`, `disable_exec`, `disable_fileops`, `disable_forward`, `readonly`,
`enable_metrics`, `max_upload_size`, `rate_limit`. Unknown keys are an error.

## Disk Layout — single `~/.hssh` home

Everything HSSH stores lives under `$HSSH_DIR` (default `~/.hssh`):

```text
~/.hssh/
  host.json            optional host config (or config.json)
  config               optional OpenSSH-style alias config
  profiles.json        saved connection favorites (no secrets stored, 0600)
  id_ed25519(.pub)     default client Ed25519 keypair (0600/0644)
  host_ed25519_key     host Ed25519 identity keypair (0600/0644)
  authorized_keys      authorized client Ed25519 public keys
  known_hosts          trusted & @revoked server fingerprints (0600)
  audit.jsonl          hash-chained tamper-evident audit log (0600)
  sessions/<id>/       per-session working dirs (--per-session-cwd only)
  history/<id>         per-session shell history (HISTFILE, 0600)
  logs/                reserved
```

## Security Model

- Credentials travel only over TLS on both WebSocket and native TCP listeners. Plaintext credentials over `http`/`ws`/raw TCP are refused by both client and server. `hssh info` also sends Bearer/Basic credentials for `/api/metrics` only over HTTPS or loopback HTTP (converting `ws://`/`wss://` targets automatically).
- Ed25519 public-key challenge-response never transmits a private key or secret, so authentication can succeed over plain HTTP/WS, **but all post-auth PTY, exec, and file traffic is plaintext**; the host logs a warning whenever pubkey auth completes without TLS.
- `/metrics`, `/api/metrics`, and `/dashboard` are gated by default: when `token` or `password` auth is configured they require matching Bearer/Basic auth over TLS or loopback (never trusting `X-Forwarded-For`); when auth is `none` or `pubkey` they allow direct loopback peers only unless `--enable-metrics` (`"enable_metrics": true`) is explicitly set.
- Remote `exec` builds its child environment from the allowlist `shell.DefaultEnv` (never leaking host `HSSH_*`, `NGROK_*`, etc.) and filters client-supplied keys via `shell.FilterClientEnv` (case-insensitively blocking dynamic linker vars, `PATH`, `PWD`/`OLDPWD`, shell injection vars, and secret prefixes).
- Introspection (`hssh sessions`) and extension connections (`exec`, file ops, `forward`, `rpc`) do not allocate a PTY or consume a `--max-sessions` slot (when the host is already at `--max-sessions`, new `/connect` upgrades are still rejected with HTTP 503).
- Fail-closed defaults: no-auth mode requires explicit `--allow-unauthenticated`, unknown flags/config keys and JSON type mismatches are errors, unknown RBAC roles are denied, invalid `StrictHostKeyChecking` values fail closed, and symlink/traversal escapes are blocked on both server (`fileops.Store.Resolve`) and client (`FileGetDir`).
- Native TCP listener (`--tcp-addr`) enforces rate limiting, idle read deadline, malformed-frame limit, and requires authentication before dispatching RPC whenever host auth is enabled.
- Session resume requires `--allow-resume`, fresh authentication, matching client IP, and a valid 32-char lowercase hex session ID.
- HTTP responses send `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, strict CSP, and no CORS headers. `Origin` is checked against `Host` on WebSocket upgrades.
- Control frames are hard-capped at `1 MiB` (`protocol.MaxControlFrame`). Delta reconstruction streams directly to a temp file (`ApplyDeltaFile`), requires a non-empty matching SHA-256 digest, and enforces `MaxFileBytes` to prevent amplification DoS.
- Logs redact secrets by key name and `password=`/`token=` patterns. Audit logs record the real actor identity (client IP plus Ed25519 fingerprint when applicable). In-memory agent (`internal/sshagent`) zeroes private keys on unload/clear/expiry/exhaustion.

## Protocol (HSSH/1, summary)

- Every frame is `[1 byte opcode][payload]`:
  - `0x01` input (c→s raw bytes), `0x02` output (s→c raw bytes)
  - `0x10-0x1B` core control (`hello`, `auth`, `auth_result`, `terminal_start`, `terminal_input`, `resize`, `signal`, `exit`, `session_info`, `disconnect`, `error`, `auth_challenge`)
  - `0x20-0x21` `ping` / `pong`
  - `0x30-0x31` `sessions_request` / `sessions_list`
  - `0x40-0x44` remote exec (`exec_request`, `exec_stdout`, `exec_stderr`, `exec_exit`, `exec_cancel`)
  - `0x50-0x52` file ops & delta sync (`file_request`, `file_reply`, `file_data`)
  - `0x60-0x63` port forwarding (`fwd_open`, `fwd_opened`, `fwd_data`, `fwd_close`)
  - `0x70-0x71` typed RPC (`rpc_request`, `rpc_response`)
- Handshake order: `hello` → optional `auth_challenge` (Ed25519 host key + nonce) → `auth_result` (challenge) → `auth` (password/token/pubkey + optional `resume`) → `auth_result` (ok) → `terminal_start`, `sessions_request`, or extension opcode.

## Project Layout

```text
cmd/hssh/main.go      entrypoint
internal/
  audit/              SHA-256 hash-chained append-only audit log
  auth/               password/token verifier (constant-time, TLS-gated)
  cli/                commands, strict flag parser, prompts, help
  client/             discovery, WS/auth/pubkey handshake, raw PTY loops, exec/fileops/forward/RPC, reconnect loop
  config/             host/client config, JSON loader, paths, saved profiles
  fileops/            root-confined file store, SHA-256 streaming, block-delta sync
  forward/            -L/-R/-D spec parser & RFC 1928 SOCKS5 handshake
  hostkey/            Ed25519 keygen, fingerprints, authorized_keys, known_hosts (@revoked)
  httpapi/            /, /health, /version, /connect, /metrics, /api/status, /api/metrics, /dashboard
  logging/            redacting structured logger
  netres/             exponential backoff + jitter, RTT quality monitor, network fingerprint, safe queue
  pqkex/              hybrid X25519 + ML-KEM-768 post-quantum key exchange (stdlib crypto/mlkem)
  protocol/           HSSH/1 opcodes, codec, extension frames, 64-slot anti-replay window
  pty/                pure-Go OS-specific PTY backends (Linux/Android, macOS, FreeBSD, OpenBSD/NetBSD, Windows ConPTY)
  ratelimit/          bounded per-IP token-bucket rate limiter
  rbac/               fail-closed role-based access control
  recording/          asciinema v2 recorder & SHA-256 integrity verifier
  rpc/                typed RPC dispatcher with timeouts and authz hook
  server/             host lifecycle, handshake, session resume, extensions, native TCP/TLS listener
  sessions/           session registry
  shell/              shell resolution & filtered environment
  sshagent/           in-memory Ed25519 key vault with TTL, max-uses, and zeroing
  sshconfig/          OpenSSH-style ~/.hssh/config alias parser
  terminal/           pure-Go raw mode, restore, window size, ReadPassword, escape parser, OSC 7 tracker
  transport/          framed transport interface & length-prefixed native TCP/TLS transport
  tunnel/             optional public tunnel adapters (cloudflare, ngrok, localtunnel, bore, zrok)
  ui/                 NO_COLOR/HSSH_ASCII-aware terminal printer
  wsx/                self-contained RFC 6455 WebSocket implementation
tests/                end-to-end tests driving real bin/hssh binaries through a real PTY
```

## Development & Verification

```bash
go list -m all                                # must print only github.com/hssh/hssh
time go build -o bin/hssh ./cmd/hssh          # fast pure-Go build (<30s)
go vet ./...
go test -count=1 -skip TestRunHostRefusesUnauthenticatedWithoutConfirmation ./internal/...
go test -timeout 90s ./tests                  # E2E tests (needs freshly built bin/hssh)
```

Requires Go `1.27.1+`. Notes:
- `go test -race` is not supported on `android/arm64` (Termux).
- `TestRunHostRefusesUnauthenticatedWithoutConfirmation` opens `/dev/tty` directly when run interactively; pass `-skip` in terminal sessions.
- See [plan_next.md](plan_next.md) for the future Go + C++ hybrid and ecosystem roadmap.

## Limitations & Roadmap

- Windows ConPTY cross-compiles cleanly with zero CGO, though on-device Windows testing is not run on Android/Termux.
- `hssh connect --auto-reconnect` currently retries the initial connection with backoff & network-change detection; live mid-session stream migration, QUIC transport, GUI/mobile clients, multi-language SDKs, and distributed clustering are tracked in [plan_next.md](plan_next.md).

## License

MIT — see [LICENSE](LICENSE).
