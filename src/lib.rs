//! Kestrel Rust backend library.
//!
//! Organized into domain modules under `src/`:
//! - `core` — credentials, SQLite WAL persistence, hardware probing, wire protocol, session state
//! - `security` — static regex guardrails, 2nd-pass approval gate, sandboxed process runner
//! - `agent` — diagnostic graph, workflow nodes, conversation steering, compaction, memory, evaluators
//! - `llm` — cloud/local LLM clients & SSE streaming, catalog, `llama.cpp` manager, signed manifests
//! - `observability` — native LangSmith tracing & secret redaction
//! - `server` — authenticated WebSocket IPC server & modular event handlers
//! - `stats` — cross-platform (Windows, Linux, macOS) telemetry, alarms, health checks, export
//!
//! Top-level module re-exports preserve full backwards compatibility for CLI and integration tests.

pub mod agent;
pub mod core;
pub mod llm;
pub mod observability;
pub mod security;
pub mod server;
pub mod stats;

// Backwards-compatible flat module aliases.
pub use agent::{agent_memory, context_compactor, conversation_handler, evaluators, graph, nodes};
pub use core::{credentials, db, hardware, protocol, state};
pub use llm::{
    external_llm_manager, llama_manager, llm_factory, models_dev_manager,
    offline_manifest_verifier,
};
pub use observability::langsmith;
pub use security::{command_gate, guardrails, runner};
