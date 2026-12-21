# AGENTS.md

Instructions for AI coding agents working on **HSSH** (`github.com/hssh/hssh`). Keep changes minimal, fast to build, secure by default, and strictly free of external dependencies.

## Setup, Build & Verification

- **Build binary (must stay under 30s):**
  ```bash
  time go build -o bin/hssh ./cmd/hssh
  ```
- **Static analysis:**
  ```bash
  go vet ./...
  ```
- **Verify zero external modules:**
  ```bash
  go list -m all
  ```
  Output must contain only `github.com/hssh/hssh`.
- **Run unit tests (non-interactive):**
  ```bash
  go test -count=1 ./internal/wsx ./internal/pty ./internal/terminal ./internal/server ./internal/auth ./internal/config ./internal/logging ./internal/protocol ./internal/sessions ./internal/shell ./internal/tunnel
  ```
- **Run E2E tests (requires freshly built `bin/hssh`):**
  ```bash
  go test -timeout 90s ./tests
  ```
- **Build & test expectations:** Run `go build`, `go vet ./...`, and relevant package tests before finishing any code task. Do not build when the user explicitly asks to plan only.

## Mandatory Git Workflow

- **Always create a feature branch before implementing any new feature:**
  ```bash
  git checkout -b feat/<short-feature-name>
  ```
- Never implement new features directly on `main`.
- Keep commits focused and descriptive; never force-push or rewrite shared history without asking.

## Architecture & Boundaries

- **100% Go standard library, zero CGO/C++:** Do not add third-party modules to `go.mod` or reintroduce `go.sum`.
- **Transport (`internal/wsx`):** Self-contained RFC 6455 WebSocket implementation (`ws://` and `wss://`). Validate `Sec-WebSocket-Protocol` *before* hijacking HTTP responses.
- **PTY (`internal/pty`):** Pure-Go OS-specific PTY backends (`open_linux.go`, `open_darwin.go`, `open_freebsd.go`, `open_bsd_ptm.go`, `pty_windows.go` ConPTY). Keep `syscall` platform code isolated in build-tagged files.
- **Terminal (`internal/terminal`):** Pure-Go raw mode, restore, window size, `ReadPassword`, escape parser (`~.`, `Ctrl+]`), and OSC 7 tracking. Keep UI separate from terminal/protocol logic.
- **Protocol (`internal/protocol`):** HSSH/1 binary opcode + JSON control frames (`1 MiB` hard frame cap). Validate every message strictly before use.
- **Auth & Security (`internal/auth`, `internal/config`, `internal/server`):** Fail closed. Never log passwords, tokens, or private keys. Refuse plaintext credentials over unencrypted HTTP/WS. Every file path operation must enforce root containment against path traversal.
- **Roadmap:** See [plan_next.md](plan_next.md) for the future Go + C++ and ecosystem roadmap.

## Permissions & Rules

- **Allowed without prompting:** Reading files, editing source/tests on a feature branch, running `go build`, `go vet`, and non-interactive `go test`.
- **Ask first:** Adding any external dependency, modifying CI workflows (`.github/`), deleting shared system/user caches (`GOMODCACHE`), or committing/pushing.
- **Never:**
  - Implement a new feature on `main` without creating a feature branch first.
  - Introduce silent security downgrades or insecure auth fallbacks.
  - Allow unbounded buffers or unrestricted filesystem access.
  - Modify or bypass access controls, host checks, or certificate verification by default.

## Known Pitfalls

- `internal/cli` test `TestRunHostRefusesUnauthenticatedWithoutConfirmation` opens `/dev/tty` directly and blocks when run in a terminal session; pass `-timeout 10s` or run `-skip TestRunHostRefusesUnauthenticatedWithoutConfirmation`.
- `tests/TestANSI_IsPreserved` can occasionally match `HSSH_RED` in the shell's echoed `printf` line before output arrives; re-run it if that happens.
- On Unix `struct winsize`, field order is `Rows` before `Cols`.
- In `internal/wsx/rfc6455.go`, Go's `crypto/tls` requires `ServerName` to be set even for IP literals when `InsecureSkipVerify` is false.
- Do not run full multi-OS cross-compile sweeps on low-end Android/Termux devices unless needed; building foreign stdlib caches from scratch can take minutes.
