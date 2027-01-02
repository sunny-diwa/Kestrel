//! FixAI Rust backend library.
//!
//! Full native rewrite of the FixAI (`iteration_2`) Python LangGraph diagnostic engine
//! focused on minimal memory footprint, single-pass regex guardrails, direct SQLite WAL
//! checkpointing, and low-latency Tokio async WebSocket IPC.

pub mod agent_memory;
pub mod command_gate;
pub mod context_compactor;
pub mod conversation_handler;
pub mod credentials;
pub mod db;
pub mod evaluators;
pub mod external_llm_manager;
pub mod graph;
pub mod guardrails;
pub mod hardware;
pub mod langsmith;
pub mod llama_manager;
pub mod llm_factory;
pub mod models_dev_manager;
pub mod nodes;
pub mod offline_manifest_verifier;
pub mod protocol;
pub mod runner;
pub mod server;
pub mod state;
pub mod stats;
