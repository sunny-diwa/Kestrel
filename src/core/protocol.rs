//! Typed WebSocket IPC protocol schemas (`WSEnvelope` + client/server events) for FixAI.
//!
//! 100% wire-compatible with the Python backend and Electron desktop shell.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Standard bidirectional WebSocket frame envelope with monotonic sequence counter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WSEnvelope {
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(default)]
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default)]
    pub payload: Map<String, Value>,
}

/// Lock-free monotonically increasing frame sequence generator.
#[derive(Debug, Default)]
pub struct SequenceCounter {
    seq: AtomicU64,
}

impl SequenceCounter {
    pub fn new(start: u64) -> Self {
        Self {
            seq: AtomicU64::new(start),
        }
    }

    pub fn current(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    pub fn next(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed) + 1
    }
}

// ---------------------------------------------------------------------------
// Client -> Server Event Names & Payload Schemas
// ---------------------------------------------------------------------------

pub const CLIENT_EVENT_START: &str = "start";
pub const CLIENT_EVENT_INTAKE_CHAT: &str = "intake_chat";
pub const CLIENT_EVENT_STOP: &str = "stop";
pub const CLIENT_EVENT_USER_MESSAGE: &str = "user_message";
pub const CLIENT_EVENT_YES_REPLY: &str = "yes_reply";
pub const CLIENT_EVENT_NO_REPLY: &str = "no_reply";
pub const CLIENT_EVENT_RESUME_WITH_CHANGES: &str = "resume_with_changes";
pub const CLIENT_EVENT_RESUME_WITHOUT_CHANGES: &str = "resume_without_changes";
pub const CLIENT_EVENT_PROBLEM_SOLVED: &str = "problem_solved";
pub const CLIENT_EVENT_PROBLEM_NOT_SOLVED: &str = "problem_not_solved";
pub const CLIENT_EVENT_HARDWARE_QUERY: &str = "hardware_query";
pub const CLIENT_EVENT_CATALOG_FETCH: &str = "catalog_fetch";
pub const CLIENT_EVENT_SMOKE_TEST: &str = "smoke_test";
pub const CLIENT_EVENT_SAVE_ONBOARDING_CONFIG: &str = "save_onboarding_config";
pub const CLIENT_EVENT_SET_THEME: &str = "set_theme";
pub const CLIENT_EVENT_GET_SETTINGS: &str = "get_settings";
pub const CLIENT_EVENT_DELETE_API_KEY: &str = "delete_api_key";
pub const CLIENT_EVENT_SAVE_WEB_SEARCH_SETTINGS: &str = "save_web_search_settings";
pub const CLIENT_EVENT_DOWNLOAD_OFFLINE_ASSETS: &str = "download_offline_assets";
pub const CLIENT_EVENT_UPGRADE_OFFLINE_MODEL: &str = "upgrade_offline_model";
pub const CLIENT_EVENT_CHECK_OFFLINE_MODEL_UPDATE: &str = "check_offline_model_update";
pub const CLIENT_EVENT_DETECT_EXTERNAL_SERVERS: &str = "detect_external_servers";
pub const CLIENT_EVENT_SHUTDOWN: &str = "shutdown";
pub const CLIENT_EVENT_RECONCILE_SESSION: &str = "reconcile_session";
pub const CLIENT_EVENT_LIST_SESSIONS: &str = "list_sessions";
pub const CLIENT_EVENT_LOAD_SESSION: &str = "load_session";
pub const CLIENT_EVENT_DELETE_SESSION: &str = "delete_session";
pub const CLIENT_EVENT_SYNC_SESSION_STATE: &str = "sync_session_state";
pub const CLIENT_EVENT_CLOSE_CHECK: &str = "close_check";
pub const CLIENT_EVENT_STATS_SUBSCRIBE: &str = "stats_subscribe";
pub const CLIENT_EVENT_STATS_UNSUBSCRIBE: &str = "stats_unsubscribe";
pub const CLIENT_EVENT_STATS_SNAPSHOT: &str = "stats_snapshot";
pub const CLIENT_EVENT_STATS_HISTORY: &str = "stats_history";
pub const CLIENT_EVENT_STATS_GET_ALARMS: &str = "stats_get_alarms";
pub const CLIENT_EVENT_STATS_SET_ALARM: &str = "stats_set_alarm";
pub const CLIENT_EVENT_STATS_DELETE_ALARM: &str = "stats_delete_alarm";
pub const CLIENT_EVENT_STATS_GET_ALARM_HISTORY: &str = "stats_get_alarm_history";
pub const CLIENT_EVENT_STATS_SUMMARY: &str = "stats_summary";
pub const CLIENT_EVENT_STATS_EXPORT: &str = "stats_export";
pub const CLIENT_EVENT_STATS_SET_ALARM_ENABLED: &str = "stats_set_alarm_enabled";
pub const CLIENT_EVENT_STATS_RESET_ALARMS: &str = "stats_reset_alarms";
pub const CLIENT_EVENT_STATS_DIAGNOSTICS_CONTEXT: &str = "stats_diagnostics_context";
pub const CLIENT_EVENT_SET_APPROVAL_MODE: &str = "set_approval_mode";
pub const CLIENT_EVENT_COMMAND_APPROVAL_RESPONSE: &str = "command_approval_response";
pub const CLIENT_EVENT_GET_APPROVAL_HISTORY: &str = "get_approval_history";
pub const CLIENT_EVENT_GET_OPEN_EXPOSURES: &str = "get_open_exposures";
pub const CLIENT_EVENT_CLOSE_EXPOSURE: &str = "close_exposure";
pub const CLIENT_EVENT_COMPACT_MEMORY: &str = "compact_memory";
pub const CLIENT_EVENT_GET_COMPACTION: &str = "get_compaction";
pub const CLIENT_EVENT_GET_EVAL_RESULTS: &str = "get_eval_results";
pub const CLIENT_EVENT_RUN_JUDGE_EVAL: &str = "run_judge_eval";
pub const CLIENT_EVENT_GET_AGENT_MEMORY: &str = "get_agent_memory";
pub const CLIENT_EVENT_DELETE_AGENT_MEMORY: &str = "delete_agent_memory";
pub const CLIENT_EVENT_SUBMIT_USER_FEEDBACK: &str = "submit_user_feedback";

#[derive(Debug, Clone, Deserialize)]
pub struct StartPayload {
    pub problem: String,
    #[serde(default)]
    pub thread_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IntakeChatPayload {
    pub text: String,
    #[serde(default)]
    pub new_session: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UserMessagePayload {
    pub text: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct YesReplyPayload {
    #[serde(default)]
    pub question_id: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct NoReplyPayload {
    #[serde(default)]
    pub question_id: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SmokeTestPayload {
    pub mode: String,
    #[serde(default)]
    pub provider_id: String,
    pub model: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub web_search_enabled: bool,
    #[serde(default)]
    pub tavily_key: String,
}

fn default_terms_version() -> String {
    "1.0".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveOnboardingConfigPayload {
    pub theme: String,
    pub terms_accepted: bool,
    #[serde(default = "default_terms_version")]
    pub terms_version: String,
    pub mode: String,
    #[serde(default)]
    pub provider_id: String,
    pub model: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default = "default_true")]
    pub web_search_enabled: bool,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub tavily_key: String,
    #[serde(default)]
    pub offline_tier: String,
    #[serde(default)]
    pub offline_model_path: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SetThemePayload {
    pub theme: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeleteApiKeyPayload {
    pub provider: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveWebSearchSettingsPayload {
    #[serde(default = "default_true")]
    pub web_search_enabled: bool,
    #[serde(default)]
    pub tavily_key: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct DownloadOfflineAssetsPayload {
    #[serde(default)]
    pub tier_id: Option<String>,
    #[serde(default)]
    pub storage_dir: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UpgradeOfflineModelPayload {
    #[serde(default)]
    pub tier_id: Option<String>,
    #[serde(default)]
    pub storage_dir: Option<String>,
}

fn default_archive() -> String {
    "archive".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReconcileSessionPayload {
    pub thread_id: String,
    #[serde(default = "default_archive")]
    pub action: String, // "resume" | "rollback" | "archive"
}

#[derive(Debug, Clone, Deserialize)]
pub struct SyncSessionStatePayload {
    pub thread_id: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct StatsSnapshotPayload {
    #[serde(default)]
    pub include_processes: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatsDeleteAlarmPayload {
    pub rule_id: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct StatsAlarmHistoryPayload {
    #[serde(default = "default_alarm_history_limit")]
    pub limit: usize,
}

fn default_alarm_history_limit() -> usize {
    50
}

fn default_export_format() -> String {
    "json".to_string()
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct StatsExportPayload {
    #[serde(default = "default_export_format")]
    pub format: String, // "json" | "csv"
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatsSetAlarmEnabledPayload {
    pub rule_id: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SetApprovalModePayload {
    pub mode: String, // "read_auto_write_approval" | "ask_every_command"
}

#[derive(Debug, Clone, Deserialize)]
pub struct CommandApprovalResponsePayload {
    pub approval_id: String,
    pub approved: bool,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ApprovalHistoryPayload {
    #[serde(default = "default_alarm_history_limit")]
    pub limit: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CloseExposurePayload {
    pub exposure_id: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct OpenExposuresPayload {
    #[serde(default = "default_true_flag")]
    pub only_open: bool,
}

fn default_true_flag() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CompactMemoryPayload {
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub problem_hint: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GetCompactionPayload {
    pub thread_id: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct GetEvalResultsPayload {
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default = "default_alarm_history_limit")]
    pub limit: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RunJudgeEvalPayload {
    pub thread_id: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct GetAgentMemoryPayload {
    #[serde(default)]
    pub os_name: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default = "default_alarm_history_limit")]
    pub limit: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeleteAgentMemoryPayload {
    pub memory_id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubmitUserFeedbackPayload {
    pub thread_id: String,
    pub score: f64, // 0.0 (thumbs down) .. 1.0 (thumbs up)
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub trace_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Server -> Client Event Names
// ---------------------------------------------------------------------------

pub const SERVER_EVENT_NODE_START: &str = "node_start";
pub const SERVER_EVENT_NODE_COMPLETE: &str = "node_complete";
pub const SERVER_EVENT_HYPOTHESIS_UPDATE: &str = "hypothesis_update";
pub const SERVER_EVENT_SOLUTION_UPDATE: &str = "solution_update";
pub const SERVER_EVENT_EVIDENCE_UPDATE: &str = "evidence_update";
pub const SERVER_EVENT_PAUSED: &str = "paused";
pub const SERVER_EVENT_CHAT_REPLY: &str = "chat_reply";
pub const SERVER_EVENT_AGENT_QUESTION: &str = "agent_question";
pub const SERVER_EVENT_RESUMED: &str = "resumed";
pub const SERVER_EVENT_HARDWARE_INFO: &str = "hardware_info";
pub const SERVER_EVENT_CATALOG_DATA: &str = "catalog_data";
pub const SERVER_EVENT_SMOKE_TEST_RESULT: &str = "smoke_test_result";
pub const SERVER_EVENT_SESSIONS_LIST: &str = "sessions_list";
pub const SERVER_EVENT_CLOSE_STATUS: &str = "close_status";
pub const SERVER_EVENT_ERROR: &str = "error";
pub const SERVER_EVENT_SESSION_END: &str = "session_end";
pub const SERVER_EVENT_CLOSE_WARNING: &str = "close_warning";
pub const SERVER_EVENT_STATUS_CHANGE: &str = "status_change";
pub const SERVER_EVENT_SESSION_STATE_SYNC: &str = "session_state_sync";
pub const SERVER_EVENT_REBOOT_REQUIRED: &str = "reboot_required";
pub const SERVER_EVENT_SETTINGS_DATA: &str = "settings_data";
pub const SERVER_EVENT_OFFLINE_DOWNLOAD_PROGRESS: &str = "offline_download_progress";
pub const SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT: &str = "offline_download_result";
pub const SERVER_EVENT_OFFLINE_MODEL_UPDATE_STATUS: &str = "offline_model_update_status";
pub const SERVER_EVENT_EXTERNAL_SERVERS: &str = "external_servers";
pub const SERVER_EVENT_STATS_UPDATE: &str = "stats_update";
pub const SERVER_EVENT_STATS_HISTORY_DATA: &str = "stats_history_data";
pub const SERVER_EVENT_STATS_ALARMS_DATA: &str = "stats_alarms_data";
pub const SERVER_EVENT_STATS_ALARM_TRIGGERED: &str = "stats_alarm_triggered";
pub const SERVER_EVENT_STATS_ALARM_RESOLVED: &str = "stats_alarm_resolved";
pub const SERVER_EVENT_STATS_ALARM_HISTORY: &str = "stats_alarm_history";
pub const SERVER_EVENT_STATS_SUMMARY_DATA: &str = "stats_summary_data";
pub const SERVER_EVENT_STATS_EXPORT_DATA: &str = "stats_export_data";
pub const SERVER_EVENT_STATS_DIAGNOSTICS_CONTEXT_DATA: &str = "stats_diagnostics_context_data";
pub const SERVER_EVENT_COMMAND_APPROVAL_REQUEST: &str = "command_approval_request";
pub const SERVER_EVENT_COMMAND_APPROVAL_HISTORY_DATA: &str = "command_approval_history_data";
pub const SERVER_EVENT_OPEN_EXPOSURES_DATA: &str = "open_exposures_data";
pub const SERVER_EVENT_COMPACTION_DATA: &str = "compaction_data";
pub const SERVER_EVENT_EVAL_RESULTS_DATA: &str = "eval_results_data";
pub const SERVER_EVENT_AGENT_MEMORY_DATA: &str = "agent_memory_data";
pub const SERVER_EVENT_FEEDBACK_ACK: &str = "feedback_ack";
pub const SERVER_EVENT_LLM_TOKEN: &str = "llm_token";
pub const SERVER_EVENT_COMMAND_OUTPUT_CHUNK: &str = "command_output_chunk";

/// Map internal workflow node names to human-friendly UI display names.
pub fn node_display_name(node: &str) -> &str {
    match node {
        "intake" => "Problem Analysis & System Facts",
        "initiator" => "Diagnostic Planning",
        "Evidence_SubGraph" => "System Evidence Collection",
        "run_evidence_code" => "Read-Only Evidence Check",
        "web_search" => "Web Knowledge Lookup",
        "hypothesis_generation" => "Hypothesis Generation",
        "hypothesis_limit_hit" => "Hypothesis Limit Reached",
        "solution_generation" => "Solution Planning",
        "script_generation" => "Repair Script Synthesis",
        "security_auditor" => "Security Audit",
        "rollback_info_collector" => "Pre-Repair Snapshot Planning",
        "rollback_info_security_auditor" => "Snapshot Security Audit",
        "rollback_info_runner" => "Pre-Repair Snapshot Capture",
        "rollback_infeasible_approval" => "Rollback Override Approval",
        "rollback_code_generation" => "Rollback Script Synthesis",
        "rollback_security_auditor" => "Rollback Security Audit",
        "script_completion" => "Atomic Phase Packaging",
        "script_runner" => "Executing Remediation",
        "code_output" => "Execution Result Analysis",
        "auto_rollback" => "Automatic Rollback",
        "rollback_failed_report" => "Manual Recovery Report",
        "verification_code_gen" => "Verification Script Synthesis",
        "verification_security_auditor" => "Verification Security Audit",
        "verification_runner" => "Running Verification",
        "verification_output" => "Verification Summary",
        "verification_human_approval" => "Final Confirmation",
        other => other,
    }
}
