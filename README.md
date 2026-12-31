# FixAI — Rust Engine (`rust version/`)

A ground-up native Rust rewrite of the FixAI (`iteration_2`) Python LangGraph diagnostic engine supporting **both Windows and Linux**, designed for dramatically faster startup, lower memory usage, single-pass security scanning, and zero Python/LangChain runtime overhead.

It preserves **full wire compatibility** with the existing Electron shell (`python version/iteration_2/electron/`) over the authenticated local WebSocket IPC protocol (`ws://127.0.0.1:<port>`, `.ipc_secret`, constant-time Bearer token auth, and monotonic `WSEnvelope` sequence numbers).

## Why It Is Faster & Lighter Than Python

| Area | Python (`iteration_2/`) | Rust (`rust version/`) |
| --- | --- | --- |
| Runtime | Python 3.11 + LangGraph + LangChain + Pydantic + httpx + websockets | Single stripped native binary (`opt-level = 3`, `lto = "fat"`, `panic = "abort"`) |
| Static guardrails | Loop of 12 separate compiled `re.Pattern` scans | Single-pass `regex::RegexSet` DFA scan |
| SQLite access | Opens & closes a new connection per query | Persistent WAL-mode connection (`Arc<Mutex<Connection>>`) with `PRAGMA busy_timeout=5000` & `synchronous=FULL` |
| Workflow orchestration | Dynamic LangGraph graph + `AsyncSqliteSaver` reflection | Compiled native Rust async state machine + direct `graph_checkpoints` SQLite table |
| LLM clients | `langchain-openai` / `langchain-anthropic` / `langchain-google-genai` | Pooled native `reqwest` (rustls-tls) HTTP/JSON clients |
| WebSocket broadcast | Async lock around sequential `conn.send()` calls | Per-client unbounded channel writer tasks + lock-free `AtomicU64` sequence counter |
| Safe-stop signaling | `asyncio.Event` | Lock-free `AtomicBool` (`StopSignal`) |
| Ed25519 / SHA-256 / Zip | `cryptography` + Python `hashlib` + `zipfile` | Native `ed25519-dalek`, streaming `sha2`, `zip` with strict `enclosed_name()` Zip-Slip protection |

## Module Architecture (`src/`)

- `state.rs` — `TroubleshooterState`, `Evidence`, `WebSearch`, `HypothesisPhase`, `ConversationDelta`, `apply_delta_to_state()`, `delta_to_state_patch()`, and `build_security_auditor_inputs()` (strictly excludes `user_steering_notes` and user suggestions from security auditors).
- `guardrails.rs` — Single-pass `RegexSet` pre-execution PowerShell safety scanner plus conservative `classify_script_read_only()` static write/mutation detector.
- `command_gate.rs` — 4-gate conservative command security pipeline (`ApprovalMode`, `CommandApprovalGate`, independent 2nd-pass LLM read-only verifier without steering notes, fail-closed policy, and plain-English command explanations).
- `credentials.rs` — OS credential manager integration (`FixAI/APIKey/<provider>`) using Windows Credential Manager on Windows, Keychain on macOS, and Freedesktop Secret Service (`secret-tool` over stdin, zero libdbus build dep) with automatic in-memory fallback on Linux.
- `hardware.rs` — Win32 `GlobalMemoryStatusEx`/DXGI on Windows and `/proc/meminfo`, `/sys/class/drm`, `/sys/class/power_supply`, `statvfs`, `/proc/cpuinfo`, and CUDA/Vulkan library probing on Linux (16 GB Built-in Offline AI gate).
- `db.rs` — WAL-mode SQLite database manager with `idx_single_active`, crash-lock reconciliation, `app_config`, `conversation_log`, `conversation_delta`, `command_approval_log`, and native `graph_checkpoints`.
- `protocol.rs` — Typed `WSEnvelope`, `SequenceCounter`, all client/server event schemas, and `NODE_DISPLAY_NAMES`.
- `offline_manifest_verifier.rs` — Ed25519 manifest signature verification, streaming SHA-256 validation, Zip-Slip-safe archive extraction, storage upgrade math, and asset downloader.
- `models_dev_manager.rs` — Dynamic `models.dev` catalog fetcher, 24 h atomic cache, text-model filtering, and bundled fallback (`config/models.dev.fallback.json`).
- `external_llm_manager.rs` — Concurrent probing for Ollama, LM Studio, and LocalAI endpoints.
- `llm_factory.rs` — Unified `ChatClient` HTTP implementations (OpenAI-compatible, Google Gemini, Anthropic, Tavily) and 1-token smoke tests with secret redaction.
- `llama_manager.rs` — Managed `llama-server.exe` supervisor bound to `127.0.0.1` with the 4-tier GPU → reduced offload → CPU → smaller model fallback ladder and safe model replacement.
- `runner.rs` — 10-minute per-phase watchdog, Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), atomic `phase.txt` journaling, secret-redacted `log.txt`, transient lock exponential backoff, Tier 2 health gate, and `FixAI_RebootResume` reboot handshake.
- `conversation_handler.rs` — Single-pass steering chat handler and deterministic mock delta extractor.
- `nodes.rs` — All diagnostic, security-audit, 3-tier rollback, phased execution, and verification nodes, including quote-aware `Invoke-PhaseN` splitting.
- `graph.rs` — Closed-loop async workflow executor with bounded max-3 parallel `Evidence_SubGraph` workers, Tavily bypass, mandatory interactive pauses, and post-reboot resume.
- `stats/` — Lightweight native **Windows & Linux** system telemetry & per-metric alarms (inspired by [`exelban/stats`](https://github.com/exelban/stats)):
  - `stats/metrics.rs` — Typed structs & `MetricKind` enum (`cpu_usage_pct`, `memory_usage_pct`, `swap_usage_pct`, `disk_usage_pct`, `disk_read_bytes_per_sec`, `disk_write_bytes_per_sec`, `network_rx_bytes_per_sec`, `network_tx_bytes_per_sec`, `battery_pct`, `gpu_vram_usage_pct`, `cpu_temp_c`, `gpu_temp_c`), plus `SystemTotals` (`process_count`, `thread_count`, `handle_count`) and `HostInfo`.
  - `stats/windows.rs` — Direct Win32/IP Helper/DXGI collectors (`GetSystemTimes`, `GlobalMemoryStatusEx`, `GetLogicalDrives`, `GetDiskFreeSpaceExW`, `IOCTL_DISK_PERFORMANCE`, `GetIfTable2`, `GetSystemPowerStatus`, `IDXGIAdapter3::QueryVideoMemoryInfo`, `GetPerformanceInfo`, opt-in `CreateToolhelp32Snapshot` top processes) with zero PowerShell/WMI spawning.
  - `stats/linux.rs` — Direct `/proc`, `/sys`, and `statvfs` collectors (`/proc/stat`, `/proc/meminfo`, `/proc/uptime`, `/proc/mounts` + `statvfs`, `/proc/diskstats` whole-disk filtering, `/proc/net/dev`, `/sys/class/power_supply`, `/sys/class/drm`, `/sys/class/hwmon` & `/sys/class/thermal` CPU/GPU temps, `/proc/loadavg` + `/proc/sys/fs/file-nr` totals, opt-in `/proc/<pid>/status` top processes).
  - `stats/alarms.rs` — `AlarmEngine` with `above`/`below` operators, `info`/`warning`/`critical` severities, sustained consecutive-sample debouncing, hysteresis auto-resolution, cooldown throttling, and default rules for every metric.
  - `stats/analytics.rs` — Bounded per-metric rolling window computing `min`, `max`, `avg`, `p95`, `delta`, and `trend` (`rising`/`falling`/`stable`).
  - `stats/notifications.rs` — Pluggable `AlarmSink` dispatcher (`TracingAlarmSink`, redacted `JsonlFileAlarmSink`, optional `WebhookAlarmSink`, `WindowsToastAlarmSink`, and Linux `LinuxNotifyAlarmSink` via `notify-send`).
  - `stats/export.rs` — JSON/CSV telemetry export and `build_diagnostic_context()` bridge connecting live alarms & trends directly to FixAI's AI diagnostic nodes.
  - `stats/service.rs` — Background Tokio polling task (`2s` default interval, bounded 60-sample ring buffer) using `PlatformStatsCollector` and persisting alarm rules & events in SQLite (`stats_alarm_rules`, `stats_alarm_events`).
- `server.rs` — Authenticated local WebSocket IPC server (`ws://127.0.0.1:<port>`), including subscriber-only `stats_update` streaming and broadcast `stats_alarm_triggered` / `stats_alarm_resolved` alerts.
- `main.rs` — CLI entry point (`--dev`, `--server`, `--port`, `--resume-session`, `--mock-issue`, `--inject-exit`, `--db-path`, `--parent-pid`, `--storage-dir`, `--stats-once`, `--stats-watch <SECS>`, `--stats-procs`, `--stats-summary`, `--stats-export <json|csv>`, `--stats-alarms-list`, `--stats-webhook <URL>`).

## Conservative Command Security & Approval Modes

Every PowerShell execution site (`run_evidence_code`, `rollback_info_runner`, `script_runner`, `auto_rollback`, `verification_runner`) passes through a 4-gate pipeline before anything runs:

1. **Static Banned Guardrails** — Blocks catastrophic patterns outright (cannot be overridden by user or LLM).
2. **Static Read/Write Classifier** — Any match against `WRITE_MUTATION_PATTERNS` marks the command as `write`; no LLM can downgrade a static write to read-only.
3. **Independent 2nd-Pass LLM Verification & Explanation** — A separate paranoid LLM chat (with **zero** generator reasoning or `user_steering_notes`) verifies whether the command is strictly read-only and produces a plain-English `explanation`, `side_effects`, `risk_level`, and `concerns`. Fails closed: any error, parse failure, non-`"high"` confidence, or non-empty `concerns` marks the command as `write`.
4. **User-Selectable Approval Mode** (persisted in SQLite `app_config["approval_mode"]` and logged in `command_approval_log`):
   - `read_auto_write_approval` *(default)* — Only double-verified read-only commands auto-run; every write or uncertain command pauses for explicit user approval with the plain-English explanation.
   - `ask_every_command` — Every single read and write command requires explicit per-command approval.

**Approval IPC Events:**
- Client → Server: `set_approval_mode` (`{ mode }`), `command_approval_response` (`{ approval_id, approved, reason? }`), `get_approval_history` (`{ limit? }`).
- Server → Client: `command_approval_request`, `command_approval_history_data`.

## Windows Stats & Alarms IPC Events

**Client → Server:**
- `stats_subscribe` / `stats_unsubscribe` — Toggle live `stats_update` pushes for this connection (zero push overhead when unsubscribed).
- `stats_snapshot` (`{ include_processes?: bool }`) — On-demand telemetry snapshot.
- `stats_history` — Bounded in-memory ring-buffer history.
- `stats_summary` — Rolling per-metric `min`/`max`/`avg`/`p95`/`trend`, host metadata, kernel totals, and active alarm counts.
- `stats_export` (`{ format: "json" | "csv" }`) — Export rolling telemetry history.
- `stats_diagnostics_context` — Compact diagnostic summary of active alarms and rising metrics for FixAI nodes.
- `stats_get_alarms` / `stats_set_alarm` / `stats_set_alarm_enabled` / `stats_delete_alarm` / `stats_reset_alarms` — Manage per-metric `AlarmRule`s persisted in SQLite.
- `stats_get_alarm_history` (`{ limit?: number }`) — Query persisted alarm trigger/resolve history.

**Server → Client:**
- `stats_update`, `stats_history_data`, `stats_summary_data`, `stats_export_data`, `stats_diagnostics_context_data`, `stats_alarms_data`, `stats_alarm_triggered`, `stats_alarm_resolved`, `stats_alarm_history`.

## Lightweight React Web UI (`web/`)

A minimal React 19 + Vite web dashboard (`2.1 kB` CSS + `81.5 kB` JS gzipped; zero chart/UI-kit bloat) covering **every** FixAI & Windows Stats feature:

- **System Stats** — Host summary strip, kernel totals (`processes`/`threads`/`handles`), 12 live inline SVG sparkline cards with `min`/`avg`/`p95`/trend badges and alarm threshold overlays, storage drive bars, network interfaces & GPU VRAM, opt-in top processes, and JSON/CSV export.
- **Alarms & Rules** — Manage all per-metric alarm rules (`above`/`below`, hysteresis, sustain samples, cooldown, severity, pill toggle, add/delete/reset defaults) plus live event history.
- **Diagnostics Workbench** — Chat & steering console, live stats diagnostic context bridge, evidence cards, and hypotheses/remediation script viewers.
- **Sessions** — Browse, open, and delete saved sessions.
- **Settings** — Connect directly to `ws://127.0.0.1:<port>?token=<token>` (constant-time query token auth supported in `src/server.rs`), switch themes (`Black OLED`, `Grey`, `Light`), or toggle **Live Demo Mode** to preview everything without running the backend.

```sh
cd web
npm install
npm run dev      # http://localhost:5173
npm run build    # production bundle in web/dist/
```

## Bundled Config (`config/`)

- `command_rules.md` — Editable Windows PowerShell RULE file loaded into command generators and the independent 2nd verify agent (prefers `Get-Command` discovery, bans aliases/obfuscation, enforces read-only-first and fail-closed approval rules).
- `command_rules.linux.md` — Editable Linux bash RULE file loaded on Linux/Unix (prefers `command -v` discovery, `phase_N()` splitting, read-only-first and fail-closed approval rules).
- `models.dev.fallback.json`
- `offline_manifest.fallback.json`
- `offline_manifest.fallback.json.sig`

## Build, Test & Run

> Requires the Rust toolchain (`rustc` / `cargo`, edition 2021).

```sh
# Build optimized release binary
cargo build --release

# Run all unit & end-to-end integration tests
cargo test

# Print a single Windows system stats JSON snapshot (with top processes)
cargo run --release -- --stats-once --stats-procs

# Stream live stats & alarm alerts every 2 seconds
cargo run --release -- --stats-watch 2

# Run standalone mock diagnostic (matches Python CLI)
cargo run --release -- --dev --mock-issue "No sound from speakers"

# Run with fault injection (triggers automatic rollback)
cargo run --release -- --mock-issue "No sound from speakers" --inject-exit 1:99

# Start authenticated WebSocket IPC server
cargo run --release -- --server --port 0
```
