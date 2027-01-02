//! Security boundaries: static guardrails, 2nd-pass command approval gate, sandboxed runner.

pub mod command_gate;
pub mod guardrails;
pub mod runner;
