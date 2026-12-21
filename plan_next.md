# HSSH — Future Roadmap (`plan_next.md`)

Next-phase roadmap after **HSSH v1.0.1** (100% pure Go standard library baseline).

## 1. Go + C++ Hybrid Integration (Cross-Platform)

Goal: Integrate **C++ alongside Go** across all supported platforms (**not** limited to Android) wherever native performance, OS integration, or shared core libraries provide measurable value:

- **Shared C++ Core Engine (optional build profile):** Design a clean C-ABI boundary (`extern "C"`) so Go handles orchestration/networking/CLI while C++ accelerates hot paths where benchmarks prove real gains.
- **Cross-Platform Coverage:** Linux, Windows, macOS, BSD, and Android (ARM64 & AMD64) — never Android-only.
- **Candidate C++ Modules:**
  - High-throughput streaming compression / checksum acceleration for bulk file transfers and delta sync.
  - Native OS pseudo-terminal / console / signal bridges when pure Go cannot expose a required OS API.
  - Reusable core framing / crypto / session-state library usable from future C++, Python, JS/WASM, and mobile clients.
- **Build & Fallback Discipline:**
  - Keep pure-Go builds working without requiring C++ toolchain.
  - Keep build time bounded and document exact C++ compiler requirements (Clang/GCC/MSVC) and C-ABI memory-ownership rules.
  - Verify memory safety (ASan/UBSan + fuzzing) across every Go <-> C++ boundary.

## 2. Standalone / Multi-Repo Ecosystem Milestones

Items intentionally deferred from the single-binary v1.0.1 CLI release:

- **QUIC Transport:** RFC 9000 / 9001 / 9002 transport, native multi-stream multiplexing, congestion control, and QUIC connection migration.
- **Mobile & Desktop GUI Clients:** Native Android client (touch controls, external keyboard, background lifecycle, mobile network migration) and tabbed/split-pane terminal UI.
- **Multi-Language SDKs:** Official Go, JavaScript/TypeScript, Python, Android, and Browser SDKs sharing versioned protocol schemas.
- **Distributed Server Cluster:** Multi-node registration, health checks, load balancing, shared identity store, and cross-node session handoff.
- **Hardware-Backed Security & Audit:** FIDO2/WebAuthn/HSM key integration, formal protocol specification, fuzz campaigns, and independent cryptographic review.
- **Full Wire-Level Migration & Auth Modes:** Live `hssh connect` seamless session migration with stream replay buffer, full multi-user account database, and plugin isolation sandbox.
- **Two-Way Sync & Parallel Transfer:** Bidirectional sync conflict detection/resolution, dry-run mode, resumable chunked parallel transfers, and bandwidth limits.
