//! Conservative multi-gate command security verifier and human-in-the-loop approval gate.
//!
//! Security pipeline executed before EVERY PowerShell command:
//! 1. Static banned-pattern guardrails (cannot be overridden by user or LLM).
//! 2. Static read-only vs. write/mutation classifier (an LLM can never downgrade a static write).
//! 3. Independent second-pass LLM chat verifying read-only safety AND generating a plain-English
//!    explanation of what the exact command will do (zero generator reasoning, zero steering notes).
//!    Fail-closed: any error, parse failure, or non-"high" confidence treats the command as WRITE.
//! 4. Execution approval policy:
//!    - `read_auto_write_approval` (default): only double-verified read-only commands auto-run;
//!      every write/uncertain command requires explicit per-command user approval.
//!    - `ask_every_command`: EVERY command (both read and write) requires explicit user approval.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, Mutex};
use uuid::Uuid;

use crate::guardrails::{check_script_guardrails, classify_script_read_only};
use crate::llm_factory::{invoke_structured_json, ChatClient};

/// Bundled fallback Windows rules file compiled into the binary.
pub const BUNDLED_COMMAND_RULES: &str = include_str!("../config/command_rules.md");

/// Bundled fallback Linux bash rules file compiled into the binary.
pub const BUNDLED_LINUX_COMMAND_RULES: &str = include_str!("../config/command_rules.linux.md");

/// Load the Windows PowerShell RULE file from `config/command_rules.md` on disk if present,
/// otherwise fall back to the compiled-in bundled copy.
pub fn load_command_rules() -> String {
    let candidates = [
        std::path::Path::new("config/command_rules.md"),
        std::path::Path::new("rust version/config/command_rules.md"),
    ];
    for path in candidates {
        if let Ok(contents) = std::fs::read_to_string(path) {
            let trimmed = contents.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    BUNDLED_COMMAND_RULES.trim().to_string()
}

/// Load the Linux bash RULE file from `config/command_rules.linux.md` on disk if present,
/// otherwise fall back to the compiled-in bundled copy.
pub fn load_linux_command_rules() -> String {
    let candidates = [
        std::path::Path::new("config/command_rules.linux.md"),
        std::path::Path::new("rust version/config/command_rules.linux.md"),
    ];
    for path in candidates {
        if let Ok(contents) = std::fs::read_to_string(path) {
            let trimmed = contents.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    BUNDLED_LINUX_COMMAND_RULES.trim().to_string()
}

/// Load the active platform's command RULE file (Linux bash on Linux/Unix, PowerShell on Windows).
pub fn load_active_command_rules() -> String {
    if cfg!(windows) {
        load_command_rules()
    } else {
        load_linux_command_rules()
    }
}

/// User-selectable command execution approval mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Automatically run commands ONLY when verified read-only by both static checks
    /// and an independent second LLM pass; require approval for every write/uncertain command.
    #[default]
    ReadAutoWriteApproval,
    /// Always ask explicit user approval for every single read and write command.
    AskEveryCommand,
}

impl ApprovalMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReadAutoWriteApproval => "read_auto_write_approval",
            Self::AskEveryCommand => "ask_every_command",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_lowercase().as_str() {
            "ask_every_command" | "ask_all" | "manual" | "strict" => Self::AskEveryCommand,
            _ => Self::ReadAutoWriteApproval,
        }
    }
}

/// Effective command classification after static + independent second-pass verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandKind {
    Read,
    Write,
}

impl CommandKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// Outcome of the independent second-pass read-only verification chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecondPassVerdict {
    VerifiedReadOnly,
    FlaggedWrite,
    UncertainFailClosed,
    StaticWriteDetected,
    StaticBanned,
}

impl SecondPassVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::VerifiedReadOnly => "verified_read_only",
            Self::FlaggedWrite => "flagged_write",
            Self::UncertainFailClosed => "uncertain_fail_closed",
            Self::StaticWriteDetected => "static_write_detected",
            Self::StaticBanned => "static_banned",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
struct SecondPassLlmResponse {
    #[serde(default)]
    is_read_only: bool,
    #[serde(default)]
    confidence: String, // "high" | "medium" | "low"
    #[serde(default)]
    risk_level: String, // "low" | "medium" | "high" | "critical"
    #[serde(default)]
    explanation: String,
    #[serde(default)]
    side_effects: Vec<String>,
    #[serde(default)]
    concerns: Vec<String>,
}

/// Full security verification and explanation report for one exact PowerShell script.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandGateAssessment {
    pub node: String,
    pub command: String,
    pub command_kind: CommandKind,
    pub static_read_only: bool,
    pub static_write_reasons: Vec<String>,
    pub second_pass_checked: bool,
    pub second_pass_verdict: SecondPassVerdict,
    pub second_pass_concerns: Vec<String>,
    pub risk_level: String, // "low" | "medium" | "high" | "critical"
    pub explanation: String,
    #[serde(default)]
    pub explanation_source: String, // "second_pass_llm" | "fallback" | "guardrail"
    pub side_effects: Vec<String>,
    pub blocked: bool,
    pub block_reason: Option<String>,
    pub requires_approval: bool,
}

/// Payload emitted to the UI when explicit user approval is required.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandApprovalRequest {
    pub approval_id: String,
    pub thread_id: String,
    pub approval_mode: ApprovalMode,
    #[serde(flatten)]
    pub assessment: CommandGateAssessment,
    pub timestamp_unix_ms: i64,
}

/// User decision returned from the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandApprovalDecision {
    pub approved: bool,
    #[serde(default)]
    pub reason: String,
}

/// Persisted audit record stored in SQLite `command_approval_log`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandApprovalLogEntry {
    pub approval_id: String,
    pub thread_id: String,
    pub node: String,
    pub command: String,
    pub command_kind: String,
    pub second_pass_verdict: String,
    pub risk_level: String,
    pub explanation: String,
    pub approved: bool,
    pub auto_allowed: bool,
    pub reason: String,
    pub timestamp_unix_ms: i64,
}

pub type ApprovalRequestCallback =
    Arc<dyn Fn(CommandApprovalRequest) -> BoxFuture<'static, ()> + Send + Sync>;

pub type ApprovalAuditCallback =
    Arc<dyn Fn(CommandApprovalLogEntry) -> BoxFuture<'static, ()> + Send + Sync>;

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn normalize_risk(raw: &str, kind: CommandKind) -> String {
    match raw.trim().to_lowercase().as_str() {
        "low" | "medium" | "high" | "critical" => raw.trim().to_lowercase(),
        _ => {
            if kind == CommandKind::Read {
                "low".to_string()
            } else {
                "medium".to_string()
            }
        }
    }
}

fn deterministic_explanation(script: &str, node: &str, is_read_only: bool) -> (String, Vec<String>) {
    let lower = script.to_lowercase();
    let mut effects = Vec::new();

    if lower.contains("set-service") || lower.contains("start-service") || lower.contains("restart-service") || lower.contains("stop-service") || lower.contains("systemctl ") || lower.contains("service ") {
        effects.push("Changes system service startup configuration or running state.".to_string());
    }
    if lower.contains("new-item") || lower.contains("out-file") || lower.contains("set-content") || lower.contains("copy-item") || lower.contains("remove-item") || lower.contains("rm ") || lower.contains("mv ") || lower.contains("cp ") || lower.contains("chmod ") || lower.contains("chown ") || lower.contains("tee ") {
        effects.push("Creates, modifies, permissions, or removes files/directories on disk.".to_string());
    }
    if lower.contains("reg ") || lower.contains("set-itemproperty") || lower.contains("new-itemproperty") {
        effects.push("Modifies Windows Registry keys or values.".to_string());
    }
    if lower.contains("netsh") || lower.contains("dns") || lower.contains("netadapter") || lower.contains("advfirewall") || lower.contains("nmcli") || lower.contains("iptables") || lower.contains("nft ") || lower.contains("ufw ") || lower.contains("firewall-cmd") {
        effects.push("Modifies network, DNS, adapter, or firewall configuration.".to_string());
    }
    if lower.contains("pnputil") || lower.contains("dism") || lower.contains("apt ") || lower.contains("apt-get ") || lower.contains("dnf ") || lower.contains("pacman ") || lower.contains("modprobe") {
        effects.push("Modifies system drivers, kernel modules, or installed packages.".to_string());
    }

    let purpose = match node {
        "run_evidence_code" => "gather diagnostic system information",
        "rollback_info_runner" => "capture a pre-repair backup snapshot",
        "script_runner" => "apply a system remediation change",
        "auto_rollback" => "restore the system from the pre-repair backup",
        "verification_runner" => "verify whether the issue is resolved",
        _ => "inspect or update system state",
    };

    let explanation = if is_read_only {
        format!("Read-only diagnostic script intended to {purpose} without modifying files, registry, or services.")
    } else if !effects.is_empty() {
        format!("Write/mutating script intended to {purpose}: {}", effects.join(" "))
    } else {
        format!("Script intended to {purpose} (classified conservatively as write/approval-required).")
    };

    (explanation, effects)
}

/// Evaluate a PowerShell command through all 4 conservative security gates.
///
/// Never trusts the generator LLM's claim: performs static checks + an independent
/// second-pass LLM verification chat (strictly WITHOUT `user_steering_notes`).
pub async fn verify_and_explain_command(
    script: &str,
    node: &str,
    approval_mode: ApprovalMode,
    llm: Option<&dyn ChatClient>,
    mock_mode: bool,
) -> CommandGateAssessment {
    // Gate 1: Hard static guardrail block (never bypassable).
    let guardrail = check_script_guardrails(Some(script));
    if !guardrail.allowed {
        return CommandGateAssessment {
            node: node.to_string(),
            command: script.to_string(),
            command_kind: CommandKind::Write,
            static_read_only: false,
            static_write_reasons: guardrail.violations.clone(),
            second_pass_checked: false,
            second_pass_verdict: SecondPassVerdict::StaticBanned,
            second_pass_concerns: guardrail.violations.clone(),
            risk_level: "critical".to_string(),
            explanation: "Blocked outright by static safety guardrails due to catastrophic command pattern.".to_string(),
            explanation_source: "guardrail".to_string(),
            side_effects: vec!["Potentially destructive system operation (blocked).".to_string()],
            blocked: true,
            block_reason: Some(guardrail.violations.join("; ")),
            requires_approval: false,
        };
    }

    // Gate 2: Conservative static read-only vs. write classifier.
    let static_check = classify_script_read_only(script);

    // Gate 3: Independent second-pass LLM chat (paranoid read-only verification + plain-English explanation).
    let mut second_pass_checked = false;
    let mut second_pass_verdict;
    let mut second_pass_concerns = Vec::new();
    let mut explanation = String::new();
    let mut explanation_source = String::new();
    let mut side_effects = Vec::new();
    let mut risk_level = if static_check.is_read_only {
        "low".to_string()
    } else {
        "medium".to_string()
    };
    let mut effective_kind = if static_check.is_read_only {
        CommandKind::Read
    } else {
        CommandKind::Write
    };

    if let (Some(client), false) = (llm, mock_mode) {
        second_pass_checked = true;
        let rules = load_active_command_rules();
        let shell_label = if cfg!(windows) {
            "Windows PowerShell"
        } else {
            "Linux bash shell"
        };
        let system_prompt = if static_check.is_read_only {
            format!(
                "You are an INDEPENDENT paranoid {shell_label} security verifier. \
                 DO NOT trust any claim that this script is read-only. Inspect every token, alias, \
                 pipeline, redirection, command substitution, .NET/COM/WMI call, or privileged utility. \
                 If ANY part can write files, edit config/registry, change services/processes/network/drivers/packages, \
                 download payloads, execute secondary programs, or exfiltrate data — OR if you are not 100% certain — \
                 set is_read_only=false. Also write a clear plain-English description of exactly what the command will do \
                 and flag any violation of the RULE file below (such as unverified aliases or guessed commands).\n\n\
                 === COMMAND RULES ===\n{rules}"
            )
        } else {
            format!(
                "You are a {shell_label} security explainer. This command was already flagged as WRITE/MUTATING \
                 by static analysis, so you MUST return is_read_only=false. Write a clear, concise plain-English \
                 description of exactly what this command will do, list every concrete side effect (files, config/registry, \
                 services, network, drivers, packages), note any safety concerns or RULE file violations, and assign risk_level.\n\n\
                 === COMMAND RULES ===\n{rules}"
            )
        };
        let user_prompt = format!(
            "Workflow node: {node}\nShell: {shell_label}\nStatic write indicators: {:?}\nExact script to inspect:\n{script}",
            static_check.write_reasons
        );
        let schema_hint = r#"{"is_read_only": false, "confidence": "high", "risk_level": "low", "explanation": "Plain-English summary of exactly what this command will do.", "side_effects": ["..."], "concerns": ["..."]}"#;

        match invoke_structured_json::<SecondPassLlmResponse>(
            client,
            &system_prompt,
            &user_prompt,
            schema_hint,
        )
        .await
        {
            Ok(resp) => {
                let conf = resp.confidence.trim().to_lowercase();
                let has_llm_explanation = !resp.explanation.trim().is_empty();
                if has_llm_explanation {
                    explanation = resp.explanation.trim().to_string();
                    explanation_source = "second_pass_llm".to_string();
                }
                side_effects = resp.side_effects;
                second_pass_concerns = resp.concerns;

                if !static_check.is_read_only {
                    // Static check ALWAYS wins over LLM — never downgrade write to read.
                    effective_kind = CommandKind::Write;
                    second_pass_verdict = SecondPassVerdict::StaticWriteDetected;
                    risk_level = normalize_risk(&resp.risk_level, CommandKind::Write);
                } else if resp.is_read_only
                    && conf == "high"
                    && second_pass_concerns.is_empty()
                    && has_llm_explanation
                {
                    effective_kind = CommandKind::Read;
                    second_pass_verdict = SecondPassVerdict::VerifiedReadOnly;
                    risk_level = normalize_risk(&resp.risk_level, CommandKind::Read);
                } else if !resp.is_read_only {
                    effective_kind = CommandKind::Write;
                    second_pass_verdict = SecondPassVerdict::FlaggedWrite;
                    risk_level = normalize_risk(&resp.risk_level, CommandKind::Write);
                    if second_pass_concerns.is_empty() {
                        second_pass_concerns.push(
                            "Independent 2nd LLM verification flagged this command as potentially mutating or unsafe."
                                .to_string(),
                        );
                    }
                } else if !has_llm_explanation {
                    // Fail-closed: the 2nd verify agent must describe what the command will do.
                    effective_kind = CommandKind::Write;
                    second_pass_verdict = SecondPassVerdict::UncertainFailClosed;
                    risk_level = normalize_risk(&resp.risk_level, CommandKind::Write);
                    second_pass_concerns.push(
                        "Independent 2nd verify agent did not provide a description of what the command will do; failing closed and requiring approval."
                            .to_string(),
                    );
                } else {
                    // Fail-closed when confidence != high or concerns are non-empty.
                    effective_kind = CommandKind::Write;
                    second_pass_verdict = SecondPassVerdict::UncertainFailClosed;
                    risk_level = normalize_risk(&resp.risk_level, CommandKind::Write);
                    if second_pass_concerns.is_empty() {
                        second_pass_concerns.push(format!(
                            "Independent 2nd LLM returned confidence '{conf}' (requires 'high' to auto-run read-only)."
                        ));
                    }
                }
            }
            Err(e) => {
                // Fail-closed conservative behavior: if 2nd pass fails/errors, require user approval!
                effective_kind = CommandKind::Write;
                second_pass_verdict = if static_check.is_read_only {
                    SecondPassVerdict::UncertainFailClosed
                } else {
                    SecondPassVerdict::StaticWriteDetected
                };
                risk_level = "medium".to_string();
                second_pass_concerns.push(format!(
                    "Independent 2nd LLM verification failed ({e}); failing closed and requiring approval."
                ));
            }
        }
    } else {
        // Deterministic offline / mock-mode classification & explanation.
        if static_check.is_read_only {
            second_pass_checked = true;
            effective_kind = CommandKind::Read;
            second_pass_verdict = SecondPassVerdict::VerifiedReadOnly;
            risk_level = "low".to_string();
        } else {
            effective_kind = CommandKind::Write;
            second_pass_verdict = SecondPassVerdict::StaticWriteDetected;
            risk_level = "medium".to_string();
            second_pass_concerns = static_check.write_reasons.clone();
        }
    }

    if explanation.is_empty() {
        let (det_expl, det_effects) =
            deterministic_explanation(script, node, effective_kind == CommandKind::Read);
        explanation = det_expl;
        explanation_source = "fallback".to_string();
        if side_effects.is_empty() {
            side_effects = det_effects;
        }
    }

    // Gate 4: Policy decision based on user-selected ApprovalMode.
    let requires_approval = match approval_mode {
        ApprovalMode::AskEveryCommand => true,
        ApprovalMode::ReadAutoWriteApproval => effective_kind != CommandKind::Read,
    };

    CommandGateAssessment {
        node: node.to_string(),
        command: script.to_string(),
        command_kind: effective_kind,
        static_read_only: static_check.is_read_only,
        static_write_reasons: static_check.write_reasons,
        second_pass_checked,
        second_pass_verdict,
        second_pass_concerns,
        risk_level,
        explanation,
        explanation_source,
        side_effects,
        blocked: false,
        block_reason: None,
        requires_approval,
    }
}

/// Async human-in-the-loop approval coordinator shared between `FixAIServer` and `GraphRunner`.
#[derive(Clone)]
pub struct CommandApprovalGate {
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<CommandApprovalDecision>>>>,
    on_request: Option<ApprovalRequestCallback>,
    on_audit: Option<ApprovalAuditCallback>,
    mode: Arc<Mutex<ApprovalMode>>,
}

impl CommandApprovalGate {
    pub fn new(
        initial_mode: ApprovalMode,
        on_request: Option<ApprovalRequestCallback>,
        on_audit: Option<ApprovalAuditCallback>,
    ) -> Self {
        Self {
            pending: Arc::new(Mutex::new(HashMap::new())),
            on_request,
            on_audit,
            mode: Arc::new(Mutex::new(initial_mode)),
        }
    }

    pub async fn mode(&self) -> ApprovalMode {
        *self.mode.lock().await
    }

    pub async fn set_mode(&self, mode: ApprovalMode) {
        *self.mode.lock().await = mode;
    }

    /// Record an audit event via the optional persistence callback.
    pub async fn record_audit(&self, entry: CommandApprovalLogEntry) {
        if let Some(cb) = &self.on_audit {
            cb(entry).await;
        }
    }

    /// Emit a `CommandApprovalRequest` and suspend until the user approves, denies, or cancels.
    pub async fn request_approval(
        &self,
        thread_id: &str,
        assessment: CommandGateAssessment,
    ) -> CommandApprovalDecision {
        let approval_id = format!("cmd-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let mode = self.mode().await;
        let ts = now_unix_ms();

        let Some(on_req) = &self.on_request else {
            // Fail-closed: if no UI callback is attached, NEVER auto-approve!
            let decision = CommandApprovalDecision {
                approved: false,
                reason: "No approval UI handler attached; failing closed.".to_string(),
            };
            self.record_audit(CommandApprovalLogEntry {
                approval_id,
                thread_id: thread_id.to_string(),
                node: assessment.node,
                command: assessment.command,
                command_kind: assessment.command_kind.as_str().to_string(),
                second_pass_verdict: assessment.second_pass_verdict.as_str().to_string(),
                risk_level: assessment.risk_level,
                explanation: assessment.explanation,
                approved: false,
                auto_allowed: false,
                reason: decision.reason.clone(),
                timestamp_unix_ms: ts,
            })
            .await;
            return decision;
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock().await;
            guard.insert(approval_id.clone(), tx);
        }

        let req = CommandApprovalRequest {
            approval_id: approval_id.clone(),
            thread_id: thread_id.to_string(),
            approval_mode: mode,
            assessment: assessment.clone(),
            timestamp_unix_ms: ts,
        };
        on_req(req).await;

        let decision = rx.await.unwrap_or_else(|_| CommandApprovalDecision {
            approved: false,
            reason: "Approval request cancelled or timed out.".to_string(),
        });

        self.record_audit(CommandApprovalLogEntry {
            approval_id,
            thread_id: thread_id.to_string(),
            node: assessment.node,
            command: assessment.command,
            command_kind: assessment.command_kind.as_str().to_string(),
            second_pass_verdict: assessment.second_pass_verdict.as_str().to_string(),
            risk_level: assessment.risk_level,
            explanation: assessment.explanation,
            approved: decision.approved,
            auto_allowed: false,
            reason: decision.reason.clone(),
            timestamp_unix_ms: now_unix_ms(),
        })
        .await;

        decision
    }

    /// Deliver a user's approval/denial decision to the suspended node.
    pub async fn respond(&self, approval_id: &str, decision: CommandApprovalDecision) -> bool {
        let tx = {
            let mut guard = self.pending.lock().await;
            guard.remove(approval_id)
        };
        if let Some(sender) = tx {
            sender.send(decision).is_ok()
        } else {
            false
        }
    }

    /// Deny and release all pending approval waiters (used on stop/shutdown).
    pub async fn cancel_all(&self) {
        let waiters: Vec<_> = {
            let mut guard = self.pending.lock().await;
            guard.drain().collect()
        };
        for (_, tx) in waiters {
            let _ = tx.send(CommandApprovalDecision {
                approved: false,
                reason: "Session stopped or server shut down.".to_string(),
            });
        }
    }
}
