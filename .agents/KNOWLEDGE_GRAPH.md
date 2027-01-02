# Kestrel Rust Engine — Knowledge Graph

Fast-context architectural map of `rust version/` for humans and AI agents. Machine-readable counterpart: [`knowledge_graph.json`](knowledge_graph.json).

## High-Level Component Graph

```mermaid
flowchart TD
    WebUI["React Web UI (web/src/*)"] <-->|"WebSocket WSEnvelope + Bearer/Origin"| Server["src/server.rs (FixAIServer)"]
    CLI["src/main.rs (CLI)"] --> Server
    CLI --> StatsSvc["src/stats/service.rs (StatsService)"]
    Server --> Protocol["src/protocol.rs"]
    Server --> DB["src/db.rs (SQLite WAL)"]
    Server --> Conv["src/conversation_handler.rs"]
    Conv --> Compactor["src/context_compactor.rs (Rolling Compaction)"]
    Conv --> Memory["src/agent_memory.rs (Episodic Memory, LoopGuard, RunBudget)"]
    Graph --> Memory
    Graph --> Evals["src/evaluators.rs (6 Evaluators + Judge + Golden Suite)"]
    Evals --> LangSmith
    Compactor --> DB
    Memory --> DB
    Evals --> DB
    Server --> Gate["src/command_gate.rs (CommandApprovalGate)"]
    Server --> Graph["src/graph.rs (GraphRunner)"]
    Server --> StatsSvc
    Server --> LLM["src/llm_factory.rs (HttpChatClient)"]
    LLM --> LangSmith["src/langsmith.rs (Opt-in POST /runs/batch Tracer)"]
    Graph --> LangSmith
    Gate --> LangSmith
    Server --> Llama["src/llama_manager.rs"]
    Server --> Models["src/models_dev_manager.rs"]
    Server --> Manifest["src/offline_manifest_verifier.rs"]
    Server --> ExtLLM["src/external_llm_manager.rs"]

    Graph --> Nodes["src/nodes.rs (Workflow Nodes)"]
    Nodes --> State["src/state.rs (TroubleshooterState)"]
    Nodes --> Gate
    Nodes --> Guard["src/guardrails.rs (RegexSet Scanner)"]
    Nodes --> Runner["src/runner.rs (PS/Bash Watchdog)"]
    Gate --> Guard
    Gate --> RulesWin["config/command_rules.md"]
    Gate --> RulesLin["config/command_rules.linux.md"]
    Gate --> LLM
    Runner --> Guard
    LLM --> Creds["src/credentials.rs"]
    LLM --> ExtLLM
    StatsSvc --> WinStats["src/stats/windows.rs"]
    StatsSvc --> LinStats["src/stats/linux.rs"]
    StatsSvc --> Alarms["src/stats/alarms.rs"]
    StatsSvc --> Analytics["src/stats/analytics.rs"]
    StatsSvc --> Notify["src/stats/notifications.rs"]
    StatsSvc --> Export["src/stats/export.rs"]
```

## Security Execution Pipeline (Every Command)

```mermaid
flowchart LR
    Gen["Generator Node (PS/Bash + RULES)"] --> Aud1["1st-Pass Security Auditor (NO steering notes, fail-closed)"]
    Aud1 --> G1["Gate 1: De-obfuscate + Banned RegexSet"]
    G1 -->|"blocked"| Deny["Hard Block + Audit Log"]
    G1 --> G2["Gate 2: Static Read / Write / Exposure Classifier"]
    G2 --> G3["Gate 3: 2nd Verify Agent (NO steering notes, writes explanation + reclose plan, fail-closed)"]
    G3 --> G4["Gate 4: ApprovalMode Policy (read_auto_write_approval | ask_every_command)"]
    G4 -->|"exposure"| ExpDB["Record open_exposures in SQLite"]
    ExpDB --> Exec["Run Command (Job Object / Unix PGID)"]
    G4 -->|"approved or verified read-only"| Exec
    Exec --> Close["Close/Re-harden open_exposures on finish/fail/stop"]
```

## Key SQLite Tables (`src/db.rs`)
- `app_config` — persistent settings (`approval_mode`, `theme`, `execution_mode`, `selected_provider`, `selected_model`, `external_endpoint_url`, `web_search_enabled`).
- `chat_sessions` — session metadata + partial unique index `idx_single_active`.
- `conversation_log` / `conversation_delta` / `conversation_compactions` — chat history, staged steering deltas, and incremental structured compaction checkpoints.
- `graph_checkpoints` — serialized `TroubleshooterState` + `next_node` for safe-stop & post-reboot resume.
- `stats_alarm_rules` / `stats_alarm_events` — per-metric alarm thresholds and trigger/resolve history.
- `command_approval_log` — immutable audit trail of blocked, auto-allowed, approved, and denied commands.
- `open_exposures` — tracks any temporary port/firewall/remote-access exposure and its mandatory `reclose_commands`.
- `eval_results` — persisted deterministic & LLM-judge evaluation scores per session (`trace_id`-linked for LangSmith feedback).
- `agent_memory` — cross-session secret-redacted episodic memory (`known_fix`, `failed_attempt`, `env_fact`, `user_preference`).

## Platform Dispatch Matrix
| Capability | Windows | Linux |
| --- | --- | --- |
| Shell | `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command` | `bash --noprofile --norc -euo pipefail -c` |
| Discovery rule | `Get-Command` (`config/command_rules.md`) | `command -v` (`config/command_rules.linux.md`) |
| Process isolation | Win32 Job Object (`KILL_ON_JOB_CLOSE`) | `process_group(0)` + verified `killpg` |
| Secret/DB perms | `icacls` Administrators + SYSTEM | `chmod 0700` dir / `0600` file |
| Keyring | Windows Credential Manager | `secret-tool` (stdin) → in-memory fallback |
| Telemetry | Win32 / IP Helper / DXGI | `/proc`, `/sys`, `statvfs` |
| Desktop notifications | Windows Toast (`PowerShell`) | `notify-send` (argv-only) |
| Reboot resume | Scheduled Task `FixAI_RebootResume` | `~/.config/autostart/fixai-reboot-resume.desktop` |

## Cross-Cutting Invariants Checklist
- `build_security_auditor_inputs()` excludes `user_steering_notes`, `user_suggested_hypotheses`, `user_suggested_solutions`.
- `is_safe_thread_id()` rejects `.`, `..`, and `..` substrings before joining filesystem paths.
- `validate_outbound_url()` allows `http://` only on loopback (`localhost`, `127.0.0.1`, `[::1]`) and blocks link-local metadata (`169.254.0.0/16`, `fe80::/10`).
- `llama_manager::build_launch_command()` strips `--host`, `--host=`, `--port`, `--port=`, `--api-key`, `--api-key=`, `-b`, `--bind`, `-m`, `-m=`, `-c`, `-c=`, `--ctx-size`, `--ctx-size=`, `-ngl`, `-ngl=`.
