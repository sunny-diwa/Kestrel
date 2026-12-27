//! Static single-pass regex guardrails blocking catastrophic PowerShell commands pre-execution.
//!
//! Uses `regex::RegexSet` so all patterns are scanned simultaneously in linear time O(n),
//! avoiding the per-pattern loop overhead of the Python implementation.

use std::sync::OnceLock;

use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const BANNED_PATTERNS: &[&str] = &[
    r"(?i)\bformat-volume\b",
    r"(?i)\bdiskpart\b",
    r"(?i)\b(rmdir|rd)\s+.*c:\\.*(/s|/q)\b",
    r"(?i)\b(rmdir|rd)\s+.*(/s|/q).*c:\\",
    r"(?i)\b(remove-item|rm|ri)\b.*c:\\.*-recurse\b",
    r"(?i)\b(remove-item|rm|ri)\b.*-recurse.*c:\\",
    r"(?i)\bclear-disk\b",
    r"(?i)(?:-e(?:nc(?:odedcommand)?)?)\s+[A-Za-z0-9+/=]{8,}",
    r"(?i)\b(invoke-expression|iex)\b",
    r"(?i)\breg\s+delete\s+hklm\\(system|software|sam|security)\b",
    r"(?i)\bbcdedit\b.*(/delete|/set)\b",
    r"(?i)\bvssadmin\s+delete\s+shadows\b",
];

struct CompiledGuardrails {
    set: RegexSet,
    regexes: Vec<Regex>,
}

fn compiled() -> &'static CompiledGuardrails {
    static INSTANCE: OnceLock<CompiledGuardrails> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let set = RegexSet::new(BANNED_PATTERNS).expect("valid banned regex set");
        let regexes = BANNED_PATTERNS
            .iter()
            .map(|p| Regex::new(p).expect("valid banned regex"))
            .collect();
        CompiledGuardrails { set, regexes }
    })
}

/// Returned when a PowerShell script violates static safety guardrails.
#[derive(Debug, Clone, Error)]
#[error("Script blocked by static guardrails ({} violation(s)): {}", violations.len(), violations.join("; "))]
pub struct GuardrailViolationError {
    pub violations: Vec<String>,
}

/// Outcome of scanning a PowerShell script against static guardrails.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardrailResult {
    pub allowed: bool,
    #[serde(default)]
    pub violations: Vec<String>,
    #[serde(default)]
    pub matched_patterns: Vec<String>,
}

/// Scan a PowerShell script against `BANNED_PATTERNS` in a single DFA pass.
pub fn check_script_guardrails(script: Option<&str>) -> GuardrailResult {
    let text = match script {
        Some(s) if !s.trim().is_empty() => s,
        _ => {
            return GuardrailResult {
                allowed: true,
                violations: Vec::new(),
                matched_patterns: Vec::new(),
            };
        }
    };

    let guard = compiled();
    let matches = guard.set.matches(text);
    if !matches.matched_any() {
        return GuardrailResult {
            allowed: true,
            violations: Vec::new(),
            matched_patterns: Vec::new(),
        };
    }

    let mut violations = Vec::new();
    let mut matched_patterns = Vec::new();
    for idx in matches.into_iter() {
        let pattern_str = BANNED_PATTERNS[idx];
        matched_patterns.push(pattern_str.to_string());
        let snippet = guard.regexes[idx]
            .find(text)
            .map(|m| m.as_str().trim())
            .unwrap_or("");
        violations.push(format!(
            "Matched banned pattern `{pattern_str}` on `{snippet}`"
        ));
    }

    GuardrailResult {
        allowed: false,
        violations,
        matched_patterns,
    }
}

/// Return a list of guardrail violation descriptions (empty if safe).
pub fn scan_script(script: Option<&str>) -> Vec<String> {
    check_script_guardrails(script).violations
}

/// Return `true` if the script passes all static regex guardrails.
pub fn is_script_allowed(script: Option<&str>) -> bool {
    check_script_guardrails(script).allowed
}

/// Return `Err(GuardrailViolationError)` if the script matches any banned pattern.
pub fn assert_script_safe(script: Option<&str>) -> Result<(), GuardrailViolationError> {
    let result = check_script_guardrails(script);
    if result.allowed {
        Ok(())
    } else {
        Err(GuardrailViolationError {
            violations: result.violations,
        })
    }
}
