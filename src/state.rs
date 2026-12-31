//! Unified diagnostic state schema and conversation steering delta mapping for FixAI.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Lifecycle phase of diagnostic hypothesis and solution routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum HypothesisPhase {
    #[default]
    #[serde(rename = "initial")]
    Initial,
    #[serde(rename = "info_gathering")]
    InfoGathering,
    #[serde(rename = "generated")]
    Generated,
    #[serde(rename = "hypothesis_rejected")]
    HypothesisRejected,
    #[serde(rename = "To_solution_node")]
    ToSolutionNode,
    #[serde(rename = "evaluated")]
    Evaluated,
}

impl HypothesisPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::InfoGathering => "info_gathering",
            Self::Generated => "generated",
            Self::HypothesisRejected => "hypothesis_rejected",
            Self::ToSolutionNode => "To_solution_node",
            Self::Evaluated => "evaluated",
        }
    }
}

/// Single parallel diagnostic evidence collection unit.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Evidence {
    pub parallel_chain_id: String,
    pub task: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub security_issues: Option<String>,
    #[serde(default)]
    pub stdout_or_stderr: String,
    #[serde(default)]
    pub code_summary: String,
    #[serde(default)]
    pub result_summary: String,
    #[serde(default = "default_true")]
    pub to_include_result: bool,
    #[serde(default)]
    pub ready_to_pause: bool,
}

/// Single parallel web search query and result payload.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WebSearch {
    pub parallel_search_id: String,
    pub query: String,
    #[serde(default)]
    pub result: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_os_name() -> String {
    if cfg!(windows) {
        "Windows".to_string()
    } else if cfg!(target_os = "linux") {
        "Linux".to_string()
    } else if cfg!(target_os = "macos") {
        "macOS".to_string()
    } else {
        std::env::consts::OS.to_string()
    }
}

fn default_rollback_tier() -> String {
    "surgical".to_string()
}

/// Canonical workflow state shared across all FixAI diagnostic nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TroubleshooterState {
    // Session identity
    pub thread_id: String,
    #[serde(default)]
    pub user_message: String,
    #[serde(default)]
    pub exact_problem: Option<String>,
    #[serde(default = "default_os_name")]
    pub os_name: String,

    // Execution & Safe-Stop Control (stop_requested tracked out-of-band via runner AtomicBool/Notify)
    #[serde(default)]
    pub ready_to_pause: bool,
    #[serde(default)]
    pub paused_node: Option<String>,

    // Web Search Subsystem
    #[serde(default = "default_true")]
    pub web_search_enabled: bool,
    #[serde(default)]
    pub search_queries: Vec<String>,
    #[serde(default)]
    pub web_search_results: Vec<WebSearch>,

    // Diagnostic Evidence & Hypotheses
    #[serde(default)]
    pub evidence_required: Vec<String>,
    #[serde(default)]
    pub collected_evidence: Vec<Evidence>,
    #[serde(default)]
    pub current_hypothesis: Option<String>,
    #[serde(default)]
    pub hypothesis_history: Vec<Value>,
    #[serde(default)]
    pub hypothesis_phase: HypothesisPhase,

    // Bounded Retry Counters
    #[serde(default)]
    pub hypothesis_tries: usize,
    #[serde(default)]
    pub script_retries: usize,
    #[serde(default)]
    pub security_retries: usize,
    #[serde(default)]
    pub rollback_info_retries: usize,
    #[serde(default)]
    pub rollback_gen_retries: usize,
    #[serde(default)]
    pub rollback_exec_retries: usize,
    #[serde(default)]
    pub verif_retries: usize,

    // Remediation Script & Execution Phasing
    #[serde(default)]
    pub current_solution: Option<String>,
    #[serde(default)]
    pub solution_history: Vec<Value>,
    #[serde(default)]
    pub solution_combined_feedbacks: Vec<String>,
    #[serde(default)]
    pub gen_script_phases: Vec<String>,
    #[serde(default)]
    pub ps_code: Option<String>,
    #[serde(default)]
    pub execution_output: Option<Value>,

    // Pre-Generated Rollback & Tier Classification
    #[serde(default = "default_rollback_tier")]
    pub rollback_tier: String, // "surgical" | "network_watchdog" | "servicing_reboot"
    #[serde(default)]
    pub pre_repair_snapshot: Option<Value>,
    #[serde(default = "default_true")]
    pub rollback_feasible: bool,
    #[serde(default)]
    pub proceed_without_rollback_approved: Option<bool>,
    #[serde(default)]
    pub rollback_code: Option<String>,
    #[serde(default)]
    pub rollback_security_passed: bool,
    #[serde(default)]
    pub rollback_output: Option<Value>,

    // Security Audit
    #[serde(default)]
    pub security_verdict: Option<String>,
    #[serde(default)]
    pub security_feedback: Option<String>,

    // Verification Phase
    #[serde(default = "default_true")]
    pub can_verify_using_code: bool,
    #[serde(default)]
    pub verification_code: Option<String>,
    #[serde(default)]
    pub verification_output: Option<Value>,
    #[serde(default)]
    pub problem_resolved: bool,
    #[serde(default)]
    pub approved_by_user: Option<bool>,
    #[serde(default)]
    pub feedback_by_user: Option<String>,

    // Steering vs. Facts Security Invariant
    #[serde(default)]
    pub user_suggested_hypotheses: Vec<String>,
    #[serde(default)]
    pub user_suggested_solutions: Vec<String>,
    /// All user chat steering; NEVER sent to security_auditor.
    #[serde(default)]
    pub user_steering_notes: Vec<String>,
    /// Populated strictly by intake OS queries; sent to ALL nodes.
    #[serde(default)]
    pub user_facts: Vec<String>,

    // Dynamic Limit Extensions
    #[serde(default)]
    pub max_hypothesis_tries_increase: usize,
}

impl TroubleshooterState {
    pub fn new(thread_id: impl Into<String>, user_message: impl Into<String>) -> Self {
        let msg = user_message.into();
        Self {
            thread_id: thread_id.into(),
            exact_problem: if msg.trim().is_empty() {
                None
            } else {
                Some(msg.trim().to_string())
            },
            user_message: msg,
            os_name: default_os_name(),
            ready_to_pause: false,
            paused_node: None,
            web_search_enabled: true,
            search_queries: Vec::new(),
            web_search_results: Vec::new(),
            evidence_required: Vec::new(),
            collected_evidence: Vec::new(),
            current_hypothesis: None,
            hypothesis_history: Vec::new(),
            hypothesis_phase: HypothesisPhase::Initial,
            hypothesis_tries: 0,
            script_retries: 0,
            security_retries: 0,
            rollback_info_retries: 0,
            rollback_gen_retries: 0,
            rollback_exec_retries: 0,
            verif_retries: 0,
            current_solution: None,
            solution_history: Vec::new(),
            solution_combined_feedbacks: Vec::new(),
            gen_script_phases: Vec::new(),
            ps_code: None,
            execution_output: None,
            rollback_tier: default_rollback_tier(),
            pre_repair_snapshot: None,
            rollback_feasible: true,
            proceed_without_rollback_approved: None,
            rollback_code: None,
            rollback_security_passed: false,
            rollback_output: None,
            security_verdict: None,
            security_feedback: None,
            can_verify_using_code: true,
            verification_code: None,
            verification_output: None,
            problem_resolved: false,
            approved_by_user: None,
            feedback_by_user: None,
            user_suggested_hypotheses: Vec::new(),
            user_suggested_solutions: Vec::new(),
            user_steering_notes: Vec::new(),
            user_facts: Vec::new(),
            max_hypothesis_tries_increase: 0,
        }
    }
}

/// Structured changes extracted from user conversation.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConversationDelta {
    #[serde(default)]
    pub reject_current_solution: bool,
    #[serde(default)]
    pub reject_current_hypothesis: bool,
    #[serde(default)]
    pub reject_reason: Option<String>,

    #[serde(default)]
    pub suggested_hypotheses: Vec<String>,
    #[serde(default)]
    pub suggested_solutions: Vec<String>,

    /// Subjective preferences and user-provided assertions (NEVER sent to security auditor).
    #[serde(default)]
    pub steering_notes: Option<String>,

    #[serde(default)]
    pub decision: Option<String>, // "approved" | "rejected"
    #[serde(default)]
    pub decision_reason: Option<String>,
    #[serde(default)]
    pub proceed_without_rollback_approved: Option<bool>,
    #[serde(default)]
    pub increase_max_hypothesis_tries: Option<usize>,
}

/// Sanitized input context exclusively for security auditor nodes.
/// Strictly omits `user_steering_notes`, `user_suggested_hypotheses`, and `user_suggested_solutions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAuditorInputs {
    pub os_name: String,
    pub script: Option<String>,
    pub user_facts: Vec<String>,
    pub rollback_tier: String,
}

/// Apply a `ConversationDelta` directly onto `TroubleshooterState`.
/// Never writes to `user_facts`, preserving the steering vs. objective facts invariant.
pub fn apply_delta_to_state(state: &mut TroubleshooterState, delta: &ConversationDelta) {
    if delta.reject_current_solution {
        state.hypothesis_phase = HypothesisPhase::ToSolutionNode;
        if let Some(reason) = &delta.reject_reason {
            state.solution_combined_feedbacks.push(reason.clone());
        }
    }

    if delta.reject_current_hypothesis {
        state.hypothesis_phase = HypothesisPhase::HypothesisRejected;
    }

    if !delta.suggested_hypotheses.is_empty() {
        state
            .user_suggested_hypotheses
            .extend(delta.suggested_hypotheses.iter().cloned());
    }

    if !delta.suggested_solutions.is_empty() {
        state
            .user_suggested_solutions
            .extend(delta.suggested_solutions.iter().cloned());
    }

    if let Some(note) = &delta.steering_notes {
        if !note.is_empty() {
            state.user_steering_notes.push(note.clone());
        }
    }

    match delta.decision.as_deref() {
        Some("approved") => {
            state.approved_by_user = Some(true);
        }
        Some("rejected") => {
            state.approved_by_user = Some(false);
            if let Some(reason) = &delta.decision_reason {
                state.feedback_by_user = Some(reason.clone());
            }
        }
        _ => {}
    }

    if let Some(proceed) = delta.proceed_without_rollback_approved {
        state.proceed_without_rollback_approved = Some(proceed);
    }

    if let Some(inc) = delta.increase_max_hypothesis_tries {
        state.max_hypothesis_tries_increase = state.max_hypothesis_tries_increase.saturating_add(inc);
    }
}

/// Convert a `ConversationDelta` to a JSON patch map for IPC/test parity with Python `delta_to_state_patch()`.
pub fn delta_to_state_patch(delta: &ConversationDelta) -> serde_json::Map<String, Value> {
    let mut patch = serde_json::Map::new();
    if delta.reject_current_solution {
        patch.insert(
            "hypothesis_phase".to_string(),
            Value::String(HypothesisPhase::ToSolutionNode.as_str().to_string()),
        );
        if let Some(reason) = &delta.reject_reason {
            patch.insert(
                "solution_combined_feedbacks".to_string(),
                serde_json::json!([reason]),
            );
        }
    }
    if delta.reject_current_hypothesis {
        patch.insert(
            "hypothesis_phase".to_string(),
            Value::String(HypothesisPhase::HypothesisRejected.as_str().to_string()),
        );
    }
    if !delta.suggested_hypotheses.is_empty() {
        patch.insert(
            "user_suggested_hypotheses".to_string(),
            serde_json::json!(delta.suggested_hypotheses),
        );
    }
    if !delta.suggested_solutions.is_empty() {
        patch.insert(
            "user_suggested_solutions".to_string(),
            serde_json::json!(delta.suggested_solutions),
        );
    }
    if let Some(note) = &delta.steering_notes {
        patch.insert(
            "user_steering_notes".to_string(),
            serde_json::json!([note]),
        );
    }
    match delta.decision.as_deref() {
        Some("approved") => {
            patch.insert("approved_by_user".to_string(), Value::Bool(true));
        }
        Some("rejected") => {
            patch.insert("approved_by_user".to_string(), Value::Bool(false));
            if let Some(reason) = &delta.decision_reason {
                patch.insert("feedback_by_user".to_string(), Value::String(reason.clone()));
            }
        }
        _ => {}
    }
    if let Some(proceed) = delta.proceed_without_rollback_approved {
        patch.insert(
            "proceed_without_rollback_approved".to_string(),
            Value::Bool(proceed),
        );
    }
    if let Some(inc) = delta.increase_max_hypothesis_tries {
        if inc > 0 {
            patch.insert(
                "max_hypothesis_tries_increase".to_string(),
                Value::Number(inc.into()),
            );
        }
    }
    patch
}

/// Build sanitized input context for security auditor nodes.
pub fn build_security_auditor_inputs(
    state: &TroubleshooterState,
    script: Option<&str>,
) -> SecurityAuditorInputs {
    SecurityAuditorInputs {
        os_name: state.os_name.clone(),
        script: script
            .map(|s| s.to_string())
            .or_else(|| state.ps_code.clone()),
        user_facts: state.user_facts.clone(),
        rollback_tier: state.rollback_tier.clone(),
    }
}
