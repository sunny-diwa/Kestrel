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

pub const WRITE_MUTATION_PATTERNS: &[&str] = &[
    r"(?i)\b(set|new|remove|add|clear|stop|start|restart|suspend|resume|enable|disable|reset|restore|install|uninstall|update|rename|move|copy|export|import|register|unregister|revoke|grant|block|unblock|repair|mount|dismount|initialize|optimize|compress|expand)-[a-z][a-z0-9]*\b",
    r"(?i)\bformat-(volume|disk|partition|vhd)\b",
    r"(?i)\b(out-file|tee-object|write-eventlog|write-volumeCache|send-mailmessage|start-process|start-job|invoke-webrequest|invoke-restmethod|invoke-wmimethod|invoke-cimmethod|invoke-command|invoke-expression|enter-pssession|add-type|new-object)\b",
    r"(?i)\b(iex|iwr|irm|curl|wget|del|erase|rmdir|rd|mkdir|md|xcopy|robocopy|mv|cp|rm|ri|ni|si|sp|rp)\b",
    r"(?i)\breg(\.exe)?\s+(add|delete|import|copy|restore|load|unload|save)\b",
    r"(?i)\bsc(\.exe)?\s+(config|start|stop|delete|create|failure|sdset|pause|continue)\b",
    r"(?i)\bschtasks(\.exe)?\s+/(create|delete|change|run|end)\b",
    r"(?i)\bpnputil(\.exe)?\s+/(add-driver|delete-driver|enable-device|disable-device|restart-device|install)\b",
    r"(?i)\b(netsh|dism|bcdedit|icacls|takeown|cacls|attrib|bitsadmin|certutil|mshta|rundll32|regsvr32|shutdown)(\.exe)?\b",
    r"(?i)\bsfc(\.exe)?\s+/scannow\b",
    r"(?i)\bwmic(\.exe)?\b.*\bcall\b",
    r"(?i)\b(powershell|pwsh|cmd)(\.exe)?\b",
    r"(?i)(?:>>?|[12*]>>?)\s*[^\s>=]",
    r"(?i)\[system\.io\.(file|directory|path)\]::(write|append|delete|create|move|copy)",
    r"(?i)\.(delete|create|setvalue|put|invoke|kill|terminate|start|stop)\s*\(",
    r"(?m)(?:^|[;&|]\s*)&\s+",
];

struct CompiledGuardrails {
    set: RegexSet,
    regexes: Vec<Regex>,
    write_set: RegexSet,
    write_regexes: Vec<Regex>,
}

fn compiled() -> &'static CompiledGuardrails {
    static INSTANCE: OnceLock<CompiledGuardrails> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let set = RegexSet::new(BANNED_PATTERNS).expect("valid banned regex set");
        let regexes = BANNED_PATTERNS
            .iter()
            .map(|p| Regex::new(p).expect("valid banned regex"))
            .collect();
        let write_set = RegexSet::new(WRITE_MUTATION_PATTERNS).expect("valid write regex set");
        let write_regexes = WRITE_MUTATION_PATTERNS
            .iter()
            .map(|p| Regex::new(p).expect("valid write regex"))
            .collect();
        CompiledGuardrails {
            set,
            regexes,
            write_set,
            write_regexes,
        }
    })
}

/// Result of conservative static read-only vs. write/mutation analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticReadOnlyCheck {
    pub is_read_only: bool,
    #[serde(default)]
    pub write_reasons: Vec<String>,
}

/// Conservatively determine whether a PowerShell script is strictly read-only.
///
/// Any match against `BANNED_PATTERNS` or `WRITE_MUTATION_PATTERNS` marks the script
/// as NOT read-only (an LLM can never downgrade a static write match back to read-only).
pub fn classify_script_read_only(script: &str) -> StaticReadOnlyCheck {
    if script.trim().is_empty() {
        return StaticReadOnlyCheck {
            is_read_only: true,
            write_reasons: Vec::new(),
        };
    }

    let banned = check_script_guardrails(Some(script));
    if !banned.allowed {
        return StaticReadOnlyCheck {
            is_read_only: false,
            write_reasons: banned.violations,
        };
    }

    let guard = compiled();
    let matches = guard.write_set.matches(script);
    if !matches.matched_any() {
        return StaticReadOnlyCheck {
            is_read_only: true,
            write_reasons: Vec::new(),
        };
    }

    let mut write_reasons = Vec::new();
    for idx in matches.into_iter() {
        let snippet = guard.write_regexes[idx]
            .find(script)
            .map(|m| m.as_str().trim())
            .unwrap_or("");
        write_reasons.push(format!("Detected write/exec indicator `{snippet}`"));
    }

    StaticReadOnlyCheck {
        is_read_only: false,
        write_reasons,
    }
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
