# AGENTS.md — Kestrel (Rust Engine, `rust version/`)

Fast orientation guide for coding agents editing this repository.

## Git & PR Workflow (Mandatory)
- **Never push directly to `main`** on `https://github.com/sunny-diwa/Kestrel`.
- Always create a focused branch (e.g., `fix/...`, `feat/...`), make small atomic conventional commits (`feat:`, `fix:`, `test:`, `docs:`), push the branch, and raise a Pull Request into `main`.
- **SHA-256 note:** The GitHub `Kestrel` repository uses SHA-256 object format. If pushing from a legacy SHA-1 checkout, export via `git fast-export <branch> | git -C <sha256-clone> fast-import` and push the feature branch (never `main`).
- Never commit `.env`, `.ipc_secret`, API keys, SQLite DBs, or session artifacts.

## Architecture Overview
Single-binary native Rust engine supporting **Windows** (`powershell.exe`) and **Linux** (`bash`), paired with a lightweight React 19 + Vite web UI (`web/`).

- **Entry & IPC:** `src/main.rs` (CLI), `src/server.rs` (authenticated loopback WebSocket server), `src/protocol.rs` (typed `WSEnvelope` events).
- **Workflow & Agent Runtime:** `src/graph.rs` (async state machine, bounded max-3 parallel evidence gather, `LoopGuard`, `RunBudget`, auto-eval & episodic memory hooks), `src/nodes.rs` (intake, evidence, hypothesis, solution, script gen, 5 security auditors, 3-tier rollback, verification), `src/state.rs` (`TroubleshooterState`, `build_security_auditor_inputs`), `src/conversation_handler.rs` (single-pass steering delta + incremental compaction + episodic recall), `src/context_compactor.rs` (rolling structured checkpoint & observation pruner), `src/agent_memory.rs` (SQLite cross-session lexical memory, `LoopGuard`, `RunBudget`), `src/evaluators.rs` (6 deterministic evaluators, LLM-as-Judge, golden-dataset suite runner, LangSmith feedback upload).
- **Security Pipeline:**
  - `src/guardrails.rs` — Single-pass `RegexSet` static scanner: PowerShell + Linux banned patterns, write/mutation patterns, **external exposure / port-opening patterns**, and PowerShell backtick de-obfuscation.
  - `src/command_gate.rs` — 4-gate verifier (`StaticBanned` → static read/write/exposure classifier → independent 2nd-pass LLM verifier & plain-English explainer → `ApprovalMode` policy). Loads `config/command_rules.md` (Windows) or `config/command_rules.linux.md` (Linux).
  - `src/runner.rs` — Watchdog execution, Win32 Job Objects / Unix isolated process groups (`process_group(0)` + `killpg`), owner-only ACL/`0600` perms, secret redaction, reboot handshake.
- **Persistence:** `src/db.rs` — WAL-mode SQLite (`chat_sessions`, `app_config`, `conversation_log`, `conversation_delta`, `conversation_compactions`, `graph_checkpoints`, `stats_alarm_rules`, `stats_alarm_events`, `command_approval_log`, `open_exposures`, `eval_results`, `agent_memory`).
- **Telemetry & Alarms (`src/stats/`):** `windows.rs` (Win32/DXGI), `linux.rs` (`/proc`, `/sys`, `statvfs`), `alarms.rs`, `analytics.rs`, `notifications.rs` (toast, `notify-send`, webhook, JSONL), `export.rs`, `service.rs`.
- **LLM, Tracing & Offline Stack:** `src/llm_factory.rs`, `src/langsmith.rs` (opt-in native `POST /runs/batch` tracer with secret redaction & `tokio::task_local!` nesting), `src/external_llm_manager.rs`, `src/models_dev_manager.rs`, `src/llama_manager.rs`, `src/offline_manifest_verifier.rs`, `src/credentials.rs`, `src/hardware.rs`.
- **Web UI (`web/`):** `src/App.jsx`, `src/lib/ipc.js`, `src/views/{Overview,Alarms,Workbench,Sessions,Settings}View.jsx`.

## Non-Negotiable Security Invariants
1. **No steering or memory leakage:** Security auditors and the 2nd verify agent MUST NEVER receive `user_steering_notes`, `user_suggested_hypotheses`, `user_suggested_solutions`, compacted chat memory, or episodic `agent_memory`.
2. **Static rules override LLMs:** No LLM response may downgrade a static `banned`, `write`, or `exposure` classification.
3. **Fail closed everywhere:** Missing LLM in non-mock mode, LLM errors, malformed JSON, `confidence != "high"`, non-empty `concerns`, empty `explanation`, missing UI handler, or approval timeout MUST reject or require approval — NEVER auto-run.
4. **External exposure / port-opening policy:** Commands that open ports, disable firewalls, create port forwards/tunnels, weaken SSH/RDP/WinRM/SMB, disable Defender/SELinux/AppArmor, or bind non-loopback listeners MUST be treated as `exposure` (last resort only) and MUST carry concrete `reclose_commands` recorded in `open_exposures`. Never allow skipping close/re-harden steps.
5. **Network hygiene:** Bind local servers (`FixAIServer`, `llama-server`) to loopback (`127.0.0.1`) only; block `--host=`/`--port=`/`--api-key=` overrides in `llama_manager`; require `https://` for non-loopback outbound endpoints and webhooks; block link-local metadata ranges (`169.254.0.0/16`, `fe80::/10`); use `.https_only(true)` for manifest/asset downloads.
6. **Command discovery:** Generators follow `config/command_rules.md` (`Get-Command` on Windows) and `config/command_rules.linux.md` (`command -v` on Linux), using full canonical names and no obfuscation/aliases.
7. **OS-aware execution & perms:** Use `build_shell_command()` (`powershell.exe` on Windows, `bash --noprofile --norc -euo pipefail -c` on Linux). Always apply `0700`/`0600` on Unix and Administrators/SYSTEM ACLs on Windows for `.ipc_secret`, SQLite DB, and staging dirs.

## Where To Edit Common Tasks
| Task | Files |
| --- | --- |
| Add/tune banned, write, or port-exposure regex | `src/guardrails.rs`, `tests/command_gate_tests.rs`, `tests/linux_tests.rs` |
| Change 2nd-pass LLM verification or approval modes | `src/command_gate.rs`, `src/server.rs`, `web/src/views/WorkbenchView.jsx`, `web/src/views/SettingsView.jsx` |
| Edit LLM command discovery/safety rules | `config/command_rules.md`, `config/command_rules.linux.md` |
| Add a new IPC event | `src/protocol.rs`, `src/server.rs`, `web/src/lib/ipc.js`, `web/src/App.jsx` |
| Add a new system metric or alarm rule | `src/stats/metrics.rs`, `src/stats/windows.rs`, `src/stats/linux.rs`, `src/stats/alarms.rs`, `web/src/lib/format.js` |
| Harden local server/HTTP/TLS behavior | `src/server.rs`, `src/llama_manager.rs`, `src/external_llm_manager.rs`, `src/llm_factory.rs`, `src/offline_manifest_verifier.rs`, `src/stats/notifications.rs` |

## Build & Test Commands
```sh
cargo test                                # Full Rust unit & integration test suite
cargo build --release                     # Optimized stripped binary
npm --prefix web run build                # Production React bundle
cargo run -- --stats-once --stats-procs   # One-shot telemetry JSON (Windows/Linux)
cargo run -- --server --port 8765         # Start authenticated loopback WebSocket server
```
