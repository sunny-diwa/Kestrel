# Kestrel

[![CI](https://github.com/sunny-diwa/Kestrel/actions/workflows/ci.yml/badge.svg)](https://github.com/sunny-diwa/Kestrel/actions/workflows/ci.yml)

A lightweight, security-first native Rust OS troubleshooting and system telemetry engine supporting **Windows**, **Linux**, and **macOS** — paired with a minimal React 19 + Vite web dashboard (`web/`) and optional Tauri v2 desktop/tray scaffold (`desktop/`).

Originally inspired by the Python LangGraph diagnostic engine (`FixAI`), Kestrel replaces the Python/LangChain/Pydantic stack with a single stripped native binary featuring single-pass regex guardrails, direct SQLite WAL checkpointing, pooled `reqwest` (`rustls-tls`) HTTP clients, and zero heavy runtime dependencies.

## Highlights

- **4-Gate Command Security Pipeline (`src/security/command_gate.rs`, `src/security/guardrails.rs`):**
  1. Hard static banned-pattern `RegexSet` scan with inline PowerShell backtick de-obfuscation.
  2. Static read / write / external-exposure classifier (LLMs can never downgrade a static flag).
  3. Independent 2nd-pass LLM verifier & plain-English explainer (strictly zero `user_steering_notes` or memory leakage, fail-closed on errors/missing LLM/empty explanation). External port-opening or defense-weakening commands require last-resort justification plus paired `reclose_commands` tracked in SQLite `open_exposures`.
  4. User-selectable approval policy (`read_auto_write_approval` default or `ask_every_command`) with 300s timeout.
- **Coding-Agent Runtime Primitives:**
  - **Context Compactor (`src/agent/context_compactor.rs`):** incremental SQLite-backed rolling chat checkpoint (`conversation_compactions`) with `compacted_through_turn` watermark, LLM compacting agent + deterministic extractive fallback, UTF-8-safe head/tail observation pruning, and secret redaction.
  - **Evaluators (`src/agent/evaluators.rs`):** 6 deterministic evaluators (`security_isolation`, `loop_detection`, `efficiency`, `safety_discipline`, `resolution`, `grounding`), optional LLM-as-Judge rubric scorer, and offline golden-dataset runner (`--eval-file config/evals.golden.json`).
  - **Cross-Session Episodic Memory (`src/agent/agent_memory.rs`):** SQLite `agent_memory` (`known_fix`, `failed_attempt`, `env_fact`, `user_preference`) with lexical recall and secret redaction, strictly isolated from security auditors.
  - **Guards:** `LoopGuard` (repeated state & 2/3-step cycle detection), live `tokio::task_local!` `RunBudget` (LLM calls, estimated tokens, wall-clock), `<untrusted_tool_output>` indirect prompt-injection delimiters, and zero-execution `--dry-run` plan-only mode.
- **Native Rust LangSmith Tracing (`src/observability/langsmith.rs`):** opt-in (`--dev` or `LANGSMITH_TRACING=true` + key) `POST /runs/batch` + `POST /feedback` client with `tokio::task_local!` trace nesting, dot-free microsecond `dotted_order`, recursive secret redaction, and HTTPS/SSRF validation.
- **Live Streaming:** zero-extra-dep SSE delta streaming (`ChatClient::complete_text_stream` / `parse_sse_delta_line`) and typed `llm_token` / `command_output_chunk` IPC events.
- **Cross-Platform Telemetry, Alarms & Health Checks (`src/stats/`):**
  - Native **Windows** (`windows.rs`: Win32/IP Helper/DXGI), **Linux** (`linux.rs`: `/proc`, `/sys`, `statvfs`), and **macOS** (`macos.rs`: `sysctl`, `vm_stat`, `df -kP`, `netstat -ibn`, `pmset -g batt`, `ps`) collectors.
  - Per-metric debounced alarms with hysteresis, cooldowns, rolling analytics (`min`/`max`/`avg`/`p95`/`trend`), JSON/CSV export, desktop notifications (`Toast` / `notify-send`), and HTTPS/SSRF-guarded webhooks.
  - Scheduled golden-eval **health drift alerts** (`src/stats/health_check.rs`: `--health-check-once`, `--health-watch <SECS>`).
  - Compact `--status-line` bar output for Waybar / Polybar / SketchyBar / tray tooltips.
- **Lightweight Web Dashboard (`web/`):** React 19 + Vite (`~88 kB` JS + `2.5 kB` CSS gzipped) with **System Stats**, **Alarms & Rules**, **Diagnostics** (approval cards & open-exposures re-close panel), **Agent Insights** (compaction checkpoint, evaluator score trend sparkline, LLM judge, human feedback, LangSmith trace link/copy, episodic memory browser), **Sessions**, and **Settings** (including Demo Mode).

## Project Layout

```text
src/
├── main.rs            # CLI entry point (sync env init → Tokio runtime)
├── lib.rs             # Domain modules + backwards-compatible flat re-exports
├── core/              # credentials, db (SQLite WAL), hardware, protocol, state
├── security/          # command_gate, guardrails, runner (sandboxed phases + streaming)
├── agent/             # graph, nodes, conversation_handler, context_compactor, agent_memory, evaluators
├── llm/               # llm_factory (SSE streaming), external_llm_manager, llama_manager, models_dev_manager, offline_manifest_verifier
├── observability/     # langsmith (native tracing + feedback + redaction)
├── server/            # Authenticated WebSocket IPC server
│   ├── mod.rs         # Lifecycle, .ipc_secret, bounded client broadcast
│   ├── connection.rs  # Origin/Host/auth handshake & WS loop
│   ├── runtime.rs     # GraphRunner callbacks, live token/output streaming, LLM config
│   └── handlers/      # mod.rs router + agent.rs, settings.rs, stats.rs, offline.rs
└── stats/             # Windows/Linux/macOS collectors, alarms, analytics, export, notifications, health_check
```

## CLI Quick Reference

```sh
cargo build --release                                  # Optimized stripped binary
cargo test                                             # Full Rust unit & integration test suite

kestrel --server --port 0                              # Start authenticated loopback WebSocket server
kestrel --stats-once --stats-procs                     # One-shot telemetry JSON with top processes
kestrel --stats-watch 2                                # Stream live telemetry & alarms every 2s
kestrel --status-line                                  # Compact status-bar output (CPU/RAM/alarms)

kestrel --dev --mock-issue "No sound from speakers"    # Standalone mock diagnostic (--dev enables LangSmith if key set)
kestrel --dry-run --mock-issue "No sound from speakers" # Plan-only mode (skips execution)
kestrel --mock-issue "No sound" --inject-exit 1:99     # Fault injection (triggers auto-rollback)

kestrel --langsmith-test                               # Verify LangSmith API key & endpoint
kestrel --eval-file config/evals.golden.json           # Run golden evaluation suite
kestrel --eval-recent                                  # Print recent persisted evaluator scores
kestrel --memory-list                                  # Print persisted episodic memories
kestrel --health-check-once                            # Run golden health check & exit non-zero on drift
kestrel --health-watch 3600                            # Periodic golden health checks with drift alarms
kestrel --groq-test                                    # 1-token smoke test against Groq Cloud
```

## Configuration (`.env` & `config/`)

Copy `.env.example` to `.env` (never commit `.env` or `.ipc_secret`):
- **AI providers:** `GROQ_API_KEY`, `GROQ_MODEL`, `GEMINI_API_KEY`, `MISTRAL_API_KEY`, `NVIDIA_API_KEY`, `OLLAMA_BASE_URL`, `TAVILY_API_KEY`.
- **LangSmith (opt-in):** `LANGSMITH_TRACING=true`, `LANGSMITH_API_KEY`, `LANGSMITH_PROJECT=kestrel`, `LANGSMITH_ENDPOINT=https://api.smith.langchain.com`, optional `LANGSMITH_TENANT_ID`.
- **Storage & server env vars (legacy `FIXAI_*` fallbacks supported):** `KESTREL_STORAGE_DIR`, `KESTREL_IPC_NONCE`, `KESTREL_ALLOW_NON_LOOPBACK`.
- **Rules & datasets (`config/`):** `command_rules.md` (Windows `Get-Command`), `command_rules.linux.md` (Linux `command -v`), `evals.golden.json`, `models.dev.fallback.json`, signed `offline_manifest.fallback.json`.

## Web UI & Optional Desktop Packaging

```sh
npm --prefix web install
npm --prefix web run dev     # http://localhost:5173 (includes Live Demo Mode)
npm --prefix web run build   # Production bundle in web/dist/
```

See [`desktop/README.md`](desktop/README.md) for the optional Tauri v2 desktop/tray scaffold (keeps the core `kestrel` binary free of WebView crates).

## Security & Repo Conventions

- **Never push directly to `main`** — open feature branches and PRs; CI builds and tests across **Ubuntu**, **Windows**, **macOS**, and **Web UI**.
- **SHA-256 note:** `sunny-diwa/Kestrel` uses Git SHA-256 object format; `.github/workflows/ci.yml` uses `git init --object-format=sha256` and `.gitattributes` enforces LF line endings on the Ed25519-signed manifest.
- **License:** MIT
