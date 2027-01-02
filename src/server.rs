//! Authenticated local WebSocket IPC server for FixAI (`ws://127.0.0.1:<dynamic-port>`).
//!
//! Wire-compatible with the Electron shell (`iteration_2/electron/`) via `.ipc_secret`,
//! constant-time Bearer token authentication, and monotonic `WSEnvelope` sequence numbers.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http::StatusCode;
use rand::RngCore;
use serde_json::{json, Map, Value};
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use crate::command_gate::{
    verify_and_explain_command, ApprovalAuditCallback, ApprovalExposureCallback, ApprovalMode,
    ApprovalRequestCallback, CommandApprovalDecision, CommandApprovalGate,
};
use crate::conversation_handler::ConversationHandler;
use crate::credentials::{delete_api_key, get_masked_key, write_api_key};
use crate::db::{get_default_db_path, get_program_data_dir, DatabaseManager};
use crate::external_llm_manager::{is_loopback_host, validate_outbound_url, ExternalLLMManager};
use crate::graph::{prepare_post_reboot_resume, GraphRunner, DEFAULT_RECURSION_LIMIT};
use crate::hardware::detect_hardware;
use crate::llama_manager::{
    get_default_models_dir, get_default_runtime_dir, get_default_staging_dir, LlamaManager,
};
use crate::llm_factory::{
    arun_smoke_test, arun_tavily_smoke_test, resolve_api_key, resolve_groq_base_url,
    resolve_groq_model, ChatClient, HttpChatClient, SmokeTestResult,
};
use crate::models_dev_manager::{filter_text_catalog, ModelsDevManager};
use crate::nodes::RuntimeDependencies;
use crate::offline_manifest_verifier::{
    calculate_upgrade_storage, download_and_verify_file, download_offline_assets,
    OfflineManifestManager, ProgressCallback, DEFAULT_DOWNLOAD_BUFFER_BYTES,
};
use crate::protocol::{
    node_display_name, DeleteApiKeyPayload, DownloadOfflineAssetsPayload, IntakeChatPayload,
    NoReplyPayload, ReconcileSessionPayload, SaveOnboardingConfigPayload,
    SaveWebSearchSettingsPayload, SequenceCounter, SetThemePayload, SmokeTestPayload,
    StartPayload, SyncSessionStatePayload, UpgradeOfflineModelPayload, UserMessagePayload,
    WSEnvelope, YesReplyPayload, CLIENT_EVENT_CATALOG_FETCH,
    CLIENT_EVENT_CHECK_OFFLINE_MODEL_UPDATE, CLIENT_EVENT_CLOSE_CHECK,
    CLIENT_EVENT_CLOSE_EXPOSURE, CLIENT_EVENT_COMMAND_APPROVAL_RESPONSE,
    CLIENT_EVENT_COMPACT_MEMORY, CLIENT_EVENT_DELETE_AGENT_MEMORY,
    CLIENT_EVENT_DELETE_API_KEY, CLIENT_EVENT_DELETE_SESSION,
    CLIENT_EVENT_DETECT_EXTERNAL_SERVERS, CLIENT_EVENT_DOWNLOAD_OFFLINE_ASSETS,
    CLIENT_EVENT_GET_AGENT_MEMORY, CLIENT_EVENT_GET_APPROVAL_HISTORY,
    CLIENT_EVENT_GET_COMPACTION, CLIENT_EVENT_GET_EVAL_RESULTS,
    CLIENT_EVENT_GET_OPEN_EXPOSURES, CLIENT_EVENT_GET_SETTINGS,
    CLIENT_EVENT_HARDWARE_QUERY, CLIENT_EVENT_INTAKE_CHAT, CLIENT_EVENT_LIST_SESSIONS,
    CLIENT_EVENT_LOAD_SESSION, CLIENT_EVENT_NO_REPLY, CLIENT_EVENT_PROBLEM_NOT_SOLVED,
    CLIENT_EVENT_PROBLEM_SOLVED, CLIENT_EVENT_RECONCILE_SESSION,
    CLIENT_EVENT_RESUME_WITHOUT_CHANGES, CLIENT_EVENT_RESUME_WITH_CHANGES,
    CLIENT_EVENT_RUN_JUDGE_EVAL, CLIENT_EVENT_SAVE_ONBOARDING_CONFIG,
    CLIENT_EVENT_SAVE_WEB_SEARCH_SETTINGS, CLIENT_EVENT_SET_APPROVAL_MODE,
    CLIENT_EVENT_SET_THEME, CLIENT_EVENT_SHUTDOWN, CLIENT_EVENT_SMOKE_TEST,
    CLIENT_EVENT_START, CLIENT_EVENT_STATS_DELETE_ALARM,
    CLIENT_EVENT_STATS_DIAGNOSTICS_CONTEXT, CLIENT_EVENT_STATS_EXPORT,
    CLIENT_EVENT_STATS_GET_ALARMS, CLIENT_EVENT_STATS_GET_ALARM_HISTORY,
    CLIENT_EVENT_STATS_HISTORY, CLIENT_EVENT_STATS_RESET_ALARMS, CLIENT_EVENT_STATS_SET_ALARM,
    CLIENT_EVENT_STATS_SET_ALARM_ENABLED, CLIENT_EVENT_STATS_SNAPSHOT,
    CLIENT_EVENT_STATS_SUBSCRIBE, CLIENT_EVENT_STATS_SUMMARY, CLIENT_EVENT_STATS_UNSUBSCRIBE,
    CLIENT_EVENT_STOP, CLIENT_EVENT_SUBMIT_USER_FEEDBACK, CLIENT_EVENT_SYNC_SESSION_STATE,
    CLIENT_EVENT_UPGRADE_OFFLINE_MODEL, CLIENT_EVENT_USER_MESSAGE, CLIENT_EVENT_YES_REPLY,
    SERVER_EVENT_AGENT_MEMORY_DATA, SERVER_EVENT_AGENT_QUESTION, SERVER_EVENT_CATALOG_DATA,
    SERVER_EVENT_CHAT_REPLY, SERVER_EVENT_CLOSE_STATUS, SERVER_EVENT_CLOSE_WARNING,
    SERVER_EVENT_COMMAND_APPROVAL_HISTORY_DATA, SERVER_EVENT_COMMAND_APPROVAL_REQUEST,
    SERVER_EVENT_COMPACTION_DATA, SERVER_EVENT_ERROR, SERVER_EVENT_EVAL_RESULTS_DATA,
    SERVER_EVENT_EVIDENCE_UPDATE, SERVER_EVENT_EXTERNAL_SERVERS, SERVER_EVENT_FEEDBACK_ACK,
    SERVER_EVENT_HARDWARE_INFO, SERVER_EVENT_HYPOTHESIS_UPDATE,
    SERVER_EVENT_NODE_COMPLETE, SERVER_EVENT_NODE_START, SERVER_EVENT_OFFLINE_DOWNLOAD_PROGRESS,
    SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT, SERVER_EVENT_OFFLINE_MODEL_UPDATE_STATUS,
    SERVER_EVENT_OPEN_EXPOSURES_DATA, SERVER_EVENT_PAUSED, SERVER_EVENT_REBOOT_REQUIRED, SERVER_EVENT_RESUMED,
    SERVER_EVENT_SESSIONS_LIST, SERVER_EVENT_SESSION_END, SERVER_EVENT_SESSION_STATE_SYNC,
    SERVER_EVENT_SETTINGS_DATA, SERVER_EVENT_SMOKE_TEST_RESULT, SERVER_EVENT_SOLUTION_UPDATE,
    SERVER_EVENT_STATS_ALARMS_DATA, SERVER_EVENT_STATS_ALARM_HISTORY,
    SERVER_EVENT_STATS_ALARM_RESOLVED, SERVER_EVENT_STATS_ALARM_TRIGGERED,
    SERVER_EVENT_STATS_DIAGNOSTICS_CONTEXT_DATA, SERVER_EVENT_STATS_EXPORT_DATA,
    SERVER_EVENT_STATS_HISTORY_DATA, SERVER_EVENT_STATS_SUMMARY_DATA, SERVER_EVENT_STATS_UPDATE,
    SERVER_EVENT_STATUS_CHANGE,
};
use crate::stats::{
    AlarmRule, JsonlFileAlarmSink, StatsConfig, StatsEventCallback, StatsService, TracingAlarmSink,
};
use crate::runner::{
    build_shell_command, get_session_dir, initiate_reboot_handshake, resolve_app_executable,
    restrict_administrators_acl, run_phase_with_watchdog, unregister_reboot_task,
};
use crate::state::{ConversationDelta, TroubleshooterState};

fn validate_offline_path_within_app_data(raw: &Path, label: &str) -> Result<PathBuf> {
    if raw.as_os_str().is_empty() {
        anyhow::bail!("{label} must not be empty.");
    }
    if raw
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        anyhow::bail!("{label} must not contain parent directory traversal ('..').");
    }
    let root = crate::db::get_app_data_dir();
    let _ = fs::create_dir_all(&root);
    let canon_root = fs::canonicalize(&root).unwrap_or(root);
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        canon_root.join(raw)
    };
    let mut existing = candidate;
    let mut tail = Vec::new();
    while fs::symlink_metadata(&existing).is_err() {
        if let Some(name) = existing.file_name() {
            tail.push(name.to_os_string());
        }
        if !existing.pop() {
            break;
        }
    }
    let mut resolved = fs::canonicalize(&existing)
        .map_err(|e| anyhow::anyhow!("{label} could not be resolved safely: {e}"))?;
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    if !resolved.starts_with(&canon_root) {
        anyhow::bail!(
            "{label} must reside inside the Kestrel app data directory ({}).",
            canon_root.display()
        );
    }
    Ok(resolved)
}

fn percent_decode_query_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Drop for FixAIServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.ipc_secret_path);
    }
}

pub fn get_default_ipc_secret_path() -> PathBuf {
    get_program_data_dir().join(".ipc_secret")
}

fn random_token(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn value_to_map(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

struct ServerMutableState {
    active_thread_id: Option<String>,
    intake_thread_id: Option<String>,
    pending_resume_thread_id: Option<String>,
    current_node: Option<String>,
    paused_node: Option<String>,
    current_hyp_index: i64,
    current_hyp_text: String,
    current_sol_index: i64,
    current_sol_text: String,
    current_script: String,
    evidence_emitted_count: i64,
    pending_ws_keys: Vec<String>,
    graph_task: Option<JoinHandle<()>>,
    runtime_deps: RuntimeDependencies,
}

/// Canonical Kestrel alias for `FixAIServer`.
pub type KestrelServer = FixAIServer;

/// Hosts Kestrel's WebSocket IPC server and coordinates `GraphRunner` + `ConversationHandler`.
pub struct FixAIServer {
    pub db_path: PathBuf,
    pub ipc_secret_path: PathBuf,
    pub host: String,
    pub requested_port: u16,
    pub bound_port: Option<u16>,
    pub token: String,
    pub nonce: String,
    pub mock_mode: bool,
    pub resume_thread_id: Option<String>,
    pub reboot_dry_run: bool,
    pub db_manager: DatabaseManager,
    pub offline_manifest_manager: OfflineManifestManager,
    pub external_llm_manager: ExternalLLMManager,
    pub shutdown_notify: Arc<Notify>,
    pub shutdown_flag: Arc<std::sync::atomic::AtomicBool>,
    seq_counter: Arc<SequenceCounter>,
    clients: Arc<Mutex<HashMap<u64, mpsc::Sender<String>>>>,
    stats_subscribers: Arc<Mutex<HashSet<u64>>>,
    next_client_id: Arc<AtomicU64>,
    state: Arc<AsyncMutex<ServerMutableState>>,
    llama_manager: Arc<AsyncMutex<LlamaManager>>,
    models_dev_manager: Arc<AsyncMutex<ModelsDevManager>>,
    runner: Arc<AsyncMutex<Option<GraphRunner>>>,
    pub stats_service: StatsService,
    approval_gate: Arc<AsyncMutex<Option<Arc<CommandApprovalGate>>>>,
}

impl FixAIServer {
    pub fn new(
        db_path: Option<PathBuf>,
        ipc_secret_path: Option<PathBuf>,
        host: String,
        port: u16,
        runtime_deps: Option<RuntimeDependencies>,
        mock_mode: bool,
        resume_thread_id: Option<String>,
        reboot_dry_run: Option<bool>,
    ) -> Result<Self> {
        let resolved_db = db_path.unwrap_or_else(get_default_db_path);
        let resolved_secret = ipc_secret_path.unwrap_or_else(get_default_ipc_secret_path);
        let db_manager = DatabaseManager::new(Some(resolved_db.clone()))?;
        let token = random_token(32);
        let nonce = std::env::var("KESTREL_IPC_NONCE")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("FIXAI_IPC_NONCE").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| {
                let mut b = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut b);
                hex::encode(b)
            });

        let deps = runtime_deps.unwrap_or_else(|| {
            let mut d = RuntimeDependencies::default();
            d.mock_mode = mock_mode;
            d.db_manager = Some(db_manager.clone());
            d
        });

        let state = ServerMutableState {
            active_thread_id: None,
            intake_thread_id: None,
            pending_resume_thread_id: None,
            current_node: None,
            paused_node: None,
            current_hyp_index: -1,
            current_hyp_text: String::new(),
            current_sol_index: -1,
            current_sol_text: String::new(),
            current_script: String::new(),
            evidence_emitted_count: 0,
            pending_ws_keys: Vec::new(),
            graph_task: None,
            runtime_deps: deps,
        };

        let stats_service = StatsService::new(StatsConfig::default(), Some(db_manager.clone()));

        Ok(Self {
            db_path: resolved_db,
            ipc_secret_path: resolved_secret,
            host,
            requested_port: port,
            bound_port: None,
            token,
            nonce,
            mock_mode,
            resume_thread_id,
            reboot_dry_run: reboot_dry_run.unwrap_or(mock_mode),
            db_manager,
            offline_manifest_manager: OfflineManifestManager::default(),
            external_llm_manager: ExternalLLMManager::default(),
            shutdown_notify: Arc::new(Notify::new()),
            shutdown_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            seq_counter: Arc::new(SequenceCounter::new(0)),
            clients: Arc::new(Mutex::new(HashMap::new())),
            stats_subscribers: Arc::new(Mutex::new(HashSet::new())),
            next_client_id: Arc::new(AtomicU64::new(1)),
            state: Arc::new(AsyncMutex::new(state)),
            llama_manager: Arc::new(AsyncMutex::new(LlamaManager::default())),
            models_dev_manager: Arc::new(AsyncMutex::new(ModelsDevManager::default())),
            runner: Arc::new(AsyncMutex::new(None)),
            stats_service,
            approval_gate: Arc::new(AsyncMutex::new(None)),
        })
    }

    fn write_ipc_secret(&self, port: u16) -> Result<()> {
        if let Some(parent) = self.ipc_secret_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let _ = fs::remove_file(&self.ipc_secret_path);
        let payload = serde_json::to_string(&json!({
            "pid": std::process::id(),
            "nonce": self.nonce,
            "port": port,
            "token": self.token,
        }))?;
        let suffix = &Uuid::new_v4().simple().to_string()[..8];
        let tmp = self.ipc_secret_path.with_extension(format!("tmp-{suffix}"));
        {
            use std::io::Write;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(payload.as_bytes())?;
            f.flush()?;
        }
        restrict_administrators_acl(&tmp, false);
        fs::rename(&tmp, &self.ipc_secret_path)?;
        restrict_administrators_acl(&self.ipc_secret_path, false);
        Ok(())
    }

    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_flag.load(Ordering::SeqCst)
    }

    fn send_envelope_raw(
        seq_counter: &SequenceCounter,
        clients: &Mutex<HashMap<u64, mpsc::Sender<String>>>,
        event_type: &str,
        payload: Value,
        request_id: Option<String>,
        target_client: Option<u64>,
    ) {
        let env = WSEnvelope {
            event_type: event_type.to_string(),
            seq: seq_counter.next(),
            request_id,
            payload: value_to_map(payload),
        };
        let Ok(raw) = serde_json::to_string(&env) else {
            return;
        };
        let mut guard = match clients.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if let Some(cid) = target_client {
            if let Some(tx) = guard.get(&cid) {
                if let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(raw) {
                    guard.remove(&cid);
                }
            }
        } else {
            guard.retain(|_, tx| !matches!(tx.try_send(raw.clone()), Err(mpsc::error::TrySendError::Closed(_))));
        }
    }

    fn send_to(&self, event_type: &str, payload: Value, req_id: Option<String>, target: Option<u64>) {
        Self::send_envelope_raw(
            &self.seq_counter,
            &self.clients,
            event_type,
            payload,
            req_id,
            target,
        );
    }

    /// Bind `ws://127.0.0.1:<port>`, write `.ipc_secret`, and return `(bound_port, accept_loop_handle)`.
    pub async fn start(self: &Arc<Self>) -> Result<(u16, JoinHandle<()>)> {
        let _ = fs::remove_file(&self.ipc_secret_path);

        // Initialize GraphRunner event adapter
        let srv_weak = Arc::downgrade(self);
        let on_event: crate::graph::RunnerEventCallback = Arc::new(move |ev_type, payload| {
            let weak = srv_weak.clone();
            Box::pin(async move {
                if let Some(srv) = weak.upgrade() {
                    srv.on_runner_event(&ev_type, &payload).await;
                }
            })
        });
        {
            let mut rg = self.runner.lock().await;
            *rg = Some(GraphRunner::new(Some(self.db_manager.clone()), Some(on_event)));
        }

        // Wire per-command human-in-the-loop approval gate (static + 2nd LLM verification).
        {
            let initial_mode = self
                .db_manager
                .get_config("approval_mode", None)
                .ok()
                .flatten()
                .map(|m| ApprovalMode::parse(&m))
                .unwrap_or(ApprovalMode::ReadAutoWriteApproval);
            let req_weak = Arc::downgrade(self);
            let on_req: ApprovalRequestCallback = Arc::new(move |req| {
                let weak = req_weak.clone();
                Box::pin(async move {
                    if let Some(srv) = weak.upgrade() {
                        if let Ok(mut val) = serde_json::to_value(&req) {
                            let safe_val = crate::langsmith::redact_value(&val, &[]);
                            val = safe_val;
                            srv.send_to(SERVER_EVENT_COMMAND_APPROVAL_REQUEST, val, None, None);
                        }
                    }
                })
            });
            let db_audit = self.db_manager.clone();
            let on_audit: ApprovalAuditCallback = Arc::new(move |entry| {
                let db_c = db_audit.clone();
                Box::pin(async move {
                    if let Err(e) = db_c.record_command_approval(&entry) {
                        tracing::error!(
                            "Failed to persist command approval audit record {}: {e}",
                            entry.approval_id
                        );
                    }
                })
            });
            let gate = Arc::new(CommandApprovalGate::new(
                initial_mode,
                Some(on_req),
                Some(on_audit),
            ));
            let db_exp = self.db_manager.clone();
            let exp_weak = Arc::downgrade(self);
            let on_exp: ApprovalExposureCallback = Arc::new(move |record| {
                let db_c = db_exp.clone();
                let weak_c = exp_weak.clone();
                Box::pin(async move {
                    if let Err(e) = db_c.record_open_exposure(&record) {
                        tracing::error!(
                            "Failed to persist open exposure record {}: {e}",
                            record.exposure_id
                        );
                    }
                    if let Some(srv) = weak_c.upgrade() {
                        if let Ok(list) = srv.db_manager.list_open_exposures(true) {
                            srv.send_to(
                                SERVER_EVENT_OPEN_EXPOSURES_DATA,
                                json!({"exposures": list}),
                                None,
                                None,
                            );
                        }
                    }
                })
            });
            gate.set_exposure_callback(on_exp).await;
            *self.approval_gate.lock().await = Some(Arc::clone(&gate));
            let mut st = self.state.lock().await;
            st.runtime_deps.approval_gate = Some(gate);
        }

        // Wire UI notice callback
        {
            let weak = Arc::downgrade(self);
            let mut st = self.state.lock().await;
            if st.runtime_deps.ui_notice_fn.is_none() {
                st.runtime_deps.ui_notice_fn = Some(Arc::new(move |msg: String| {
                    let weak_c = weak.clone();
                    Box::pin(async move {
                        if let Some(srv) = weak_c.upgrade() {
                            tracing::warn!("{msg}");
                            srv.send_to(
                                SERVER_EVENT_CHAT_REPLY,
                                json!({
                                    "text": msg,
                                    "proposed_delta": ConversationDelta::default(),
                                    "proposed_changes_summary": []
                                }),
                                None,
                                None,
                            );
                        }
                    })
                }));
            }
        }

        let allow_non_loopback =
            std::env::var("KESTREL_ALLOW_NON_LOOPBACK").as_deref() == Ok("1")
                || std::env::var("FIXAI_ALLOW_NON_LOOPBACK").as_deref() == Ok("1");
        if !is_loopback_host(&self.host) && !allow_non_loopback {
            anyhow::bail!(
                "Refusing to bind Kestrel WebSocket server to non-loopback host '{}'. Set KESTREL_ALLOW_NON_LOOPBACK=1 (or legacy FIXAI_ALLOW_NON_LOOPBACK=1) to override.",
                self.host
            );
        }
        let addr: SocketAddr = format!("{}:{}", self.host, self.requested_port).parse()?;
        let listener = TcpListener::bind(addr).await?;
        let bound_port = listener.local_addr()?.port();
        self.write_ipc_secret(bound_port)?;

        if let Some(ref resume_tid) = self.resume_thread_id {
            unregister_reboot_task(self.reboot_dry_run);
            if let Ok(lock) = self.db_manager.check_crash_lock(Some(resume_tid)) {
                if !lock.locked {
                    let mut st = self.state.lock().await;
                    st.active_thread_id = Some(resume_tid.clone());
                    let _ = prepare_post_reboot_resume(
                        &self.db_manager,
                        resume_tid,
                        st.runtime_deps.session_base_dir.as_deref(),
                    );
                    st.pending_resume_thread_id = Some(resume_tid.clone());
                }
            }
        }

        if !self.mock_mode {
            {
                let mut mgr = self.models_dev_manager.lock().await;
                mgr.start_background_refresh(None);
            }
            let manifest_mgr = self.offline_manifest_manager.clone();
            tokio::spawn(async move {
                let _ = manifest_mgr.afetch_and_verify().await;
            });
            let _ = self.aconfigure_llm_from_db().await;
        }

        let srv_stats_weak = Arc::downgrade(self);
        let stats_cb: StatsEventCallback = Arc::new(move |snapshot, events| {
            let weak = srv_stats_weak.clone();
            Box::pin(async move {
                let Some(srv) = weak.upgrade() else {
                    return;
                };
                let subs: Vec<u64> = {
                    let g = srv.stats_subscribers.lock().expect("stats_subscribers lock");
                    g.iter().copied().collect()
                };
                if !subs.is_empty() {
                    if let Ok(snap_val) = serde_json::to_value(&snapshot) {
                        for cid in subs {
                            srv.send_to(SERVER_EVENT_STATS_UPDATE, snap_val.clone(), None, Some(cid));
                        }
                    }
                }
                for ev in events {
                    let event_name = if ev.kind == "resolved" {
                        SERVER_EVENT_STATS_ALARM_RESOLVED
                    } else {
                        SERVER_EVENT_STATS_ALARM_TRIGGERED
                    };
                    if let Ok(ev_val) = serde_json::to_value(&ev) {
                        srv.send_to(event_name, ev_val, None, None);
                    }
                }
            })
        });
        if !self.mock_mode {
            self.stats_service
                .add_alarm_sink(Arc::new(TracingAlarmSink))
                .await;
            let alarm_log_path = crate::db::get_app_data_dir().join("logs").join("alarms.jsonl");
            self.stats_service
                .add_alarm_sink(Arc::new(JsonlFileAlarmSink::new(alarm_log_path)))
                .await;
            self.stats_service.start(Some(stats_cb)).await;
        }

        let server_arc = Arc::clone(self);
        let accept_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = server_arc.shutdown_notify.notified() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let s = Arc::clone(&server_arc);
                                tokio::spawn(async move {
                                    let _ = s.handle_connection(stream).await;
                                });
                            }
                            Err(e) => {
                                tracing::warn!("WebSocket listener accept error (retrying): {e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                        }
                    }
                }
            }
        });

        Ok((bound_port, accept_handle))
    }

    pub async fn stop(&self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
        if let Some(gate) = self.approval_gate.lock().await.as_ref() {
            gate.cancel_all().await;
        }
        self.stats_service.stop().await;

        {
            self.models_dev_manager.lock().await.stop_background_refresh();
            self.llama_manager.lock().await.stop();
            let mut st = self.state.lock().await;
            if let Some(handle) = st.graph_task.take() {
                handle.abort();
            }
        }

        {
            let mut subs = self.stats_subscribers.lock().expect("stats_subscribers lock");
            subs.clear();
        }
        {
            let mut clients = self.clients.lock().expect("clients mutex poisoned");
            clients.clear();
        }

        let _ = self.db_manager.wal_checkpoint("FULL");
        let _ = fs::remove_file(&self.ipc_secret_path);
    }

    async fn handle_connection(self: Arc<Self>, stream: TcpStream) -> Result<()> {
        const MAX_WS_CLIENTS: usize = 32;
        {
            let count = self.clients.lock().unwrap_or_else(|e| e.into_inner()).len();
            if count >= MAX_WS_CLIENTS {
                anyhow::bail!("Maximum concurrent WebSocket clients ({MAX_WS_CLIENTS}) reached.");
            }
        }
        let expected_token = self.token.clone();
        let expected_auth = format!("Bearer {expected_token}");
        let enforce_loopback_host = is_loopback_host(&self.host);
        let ws_cfg = WebSocketConfig {
            max_message_size: Some(4 * 1024 * 1024),
            max_frame_size: Some(1 * 1024 * 1024),
            ..Default::default()
        };
        let ws_stream = accept_hdr_async_with_config(
            stream,
            move |req: &Request, resp: Response| {
                // DNS rebinding defense: require loopback Host when bound to loopback.
                if enforce_loopback_host {
                    let host_hdr = req
                        .headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .trim();
                    let host_ok = if host_hdr.is_empty() {
                        false
                    } else {
                        format!("http://{host_hdr}")
                            .parse::<http::Uri>()
                            .ok()
                            .and_then(|u| u.host().map(is_loopback_host))
                            .unwrap_or(false)
                    };
                    if !host_ok {
                        let mut err: ErrorResponse =
                            ErrorResponse::new(Some("Forbidden Host\n".to_string()));
                        *err.status_mut() = StatusCode::FORBIDDEN;
                        return Err(err);
                    }
                }

                // Exact Origin URI verification (blocks http://localhost.attacker.example & null).
                if let Some(raw_origin) = req.headers().get("origin") {
                    let origin = raw_origin.to_str().unwrap_or("").trim();
                    let origin_lower = origin.to_lowercase();
                    let origin_allowed = if origin_lower.starts_with("file://")
                        || origin_lower.starts_with("app://")
                    {
                        true
                    } else if let Ok(uri) = origin.parse::<http::Uri>() {
                        let scheme_ok = matches!(uri.scheme_str(), Some("http") | Some("https"));
                        let host_ok = uri.host().map(is_loopback_host).unwrap_or(false);
                        scheme_ok && host_ok
                    } else {
                        false
                    };
                    if !origin_allowed {
                        let mut err: ErrorResponse =
                            ErrorResponse::new(Some("Forbidden Origin\n".to_string()));
                        *err.status_mut() = StatusCode::FORBIDDEN;
                        return Err(err);
                    }
                }

                let auth_header = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .trim();
                let header_valid: bool =
                    auth_header.as_bytes().ct_eq(expected_auth.as_bytes()).into();
                let query_token = req
                    .uri()
                    .query()
                    .and_then(|q| {
                        q.split('&')
                            .find_map(|pair| pair.strip_prefix("token="))
                    })
                    .map(percent_decode_query_value)
                    .unwrap_or_default();
                let query_valid: bool =
                    query_token.as_bytes().ct_eq(expected_token.as_bytes()).into();
                if !(header_valid || query_valid) {
                    let mut err: ErrorResponse =
                        ErrorResponse::new(Some("Unauthorized\n".to_string()));
                    *err.status_mut() = StatusCode::UNAUTHORIZED;
                    return Err(err);
                }
                Ok(resp)
            },
            Some(ws_cfg),
        )
        .await?;

        let client_id = self.next_client_id.fetch_add(1, Ordering::Relaxed);
        let (mut ws_write, mut ws_read) = ws_stream.split();
        let (tx, mut rx) = mpsc::channel::<String>(256);

        {
            let mut guard = self.clients.lock().expect("clients mutex poisoned");
            guard.insert(client_id, tx);
        }

        let writer_handle = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if ws_write.send(Message::Text(msg.into())).await.is_err() {
                    break;
                }
            }
        });

        // Re-send any pending command approval prompts and open exposures on connect/reload.
        if let Some(gate) = self.approval_gate.lock().await.as_ref() {
            for req in gate.pending_requests().await {
                if let Ok(val) = serde_json::to_value(&req) {
                    self.send_to(
                        SERVER_EVENT_COMMAND_APPROVAL_REQUEST,
                        val,
                        None,
                        Some(client_id),
                    );
                }
            }
        }
        if let Ok(open_exps) = self.db_manager.list_open_exposures(true) {
            if !open_exps.is_empty() {
                self.send_to(
                    SERVER_EVENT_OPEN_EXPOSURES_DATA,
                    json!({"exposures": open_exps}),
                    None,
                    Some(client_id),
                );
            }
        }

        // Trigger pending post-reboot resume or crash lock prompt on initial connection
        let pending_resume = {
            let mut st = self.state.lock().await;
            st.pending_resume_thread_id.take()
        };
        if let Some(tid) = pending_resume {
            self.spawn_graph_task(None, tid).await;
        } else if let Ok(crash_lock) = self
            .db_manager
            .check_crash_lock(self.resume_thread_id.as_deref())
        {
            if crash_lock.locked {
                if let Some(orphaned) = crash_lock.orphaned_session {
                    self.send_to(
                        SERVER_EVENT_AGENT_QUESTION,
                        json!({
                            "id": format!("crash_lock:{}", orphaned.thread_id),
                            "text": format!(
                                "An incomplete active session was found ('{}'). Resume or roll back/archive it before starting a new session.",
                                if orphaned.title.is_empty() { &orphaned.thread_id } else { &orphaned.title }
                            ),
                            "buttons": ["Resume Session", "Roll Back / Archive"]
                        }),
                        None,
                        Some(client_id),
                    );
                }
            }
        }

        while let Some(msg_res) = ws_read.next().await {
            let msg = match msg_res {
                Ok(m) => m,
                Err(_) => break,
            };
            match msg {
                Message::Text(text) => match serde_json::from_str::<WSEnvelope>(&text) {
                    Ok(env) => {
                        self.dispatch_client_event(env, client_id).await;
                    }
                    Err(e) => {
                        self.send_to(
                            SERVER_EVENT_ERROR,
                            json!({"message": format!("Invalid WSEnvelope: {e}")}),
                            None,
                            Some(client_id),
                        );
                    }
                },
                Message::Close(_) => break,
                _ => {}
            }
        }

        {
            let mut subs = self.stats_subscribers.lock().expect("stats_subscribers lock");
            subs.remove(&client_id);
        }
        {
            let mut guard = self.clients.lock().expect("clients mutex poisoned");
            guard.remove(&client_id);
        }
        writer_handle.abort();
        Ok(())
    }

    async fn on_runner_event(&self, event_type: &str, payload: &Value) {
        if event_type == "node_start" {
            let node = payload.get("node").and_then(|v| v.as_str()).unwrap_or("");
            let step_key = payload
                .get("step_key")
                .and_then(|v| v.as_str())
                .unwrap_or(node);
            let display = payload
                .get("display_name")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| node_display_name(node));
            {
                let mut st = self.state.lock().await;
                st.current_node = Some(node.to_string());
                if node == "web_search" && step_key.contains(':') {
                    st.pending_ws_keys.push(step_key.to_string());
                }
            }
            self.send_to(
                SERVER_EVENT_NODE_START,
                json!({"node": node, "step_key": step_key, "display_name": display}),
                None,
                None,
            );
            if matches!(
                node,
                "script_runner" | "run_evidence_code" | "verification_runner" | "auto_rollback"
            ) {
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "running_script"}),
                    None,
                    None,
                );
            }
            return;
        }

        if event_type == "node_complete" {
            let node = payload.get("node").and_then(|v| v.as_str()).unwrap_or("");
            let update = payload.get("update").cloned().unwrap_or_else(|| json!({}));
            let mut display = node_display_name(node).to_string();
            let mut step_key = node.to_string();
            let mut details_parts: Vec<String> = Vec::new();

            if node == "intake" {
                if let Some(arr) = update.get("user_facts").and_then(|v| v.as_array()) {
                    for f in arr {
                        if let Some(s) = f.as_str() {
                            details_parts.push(s.to_string());
                        }
                    }
                }
            } else if node == "Evidence_SubGraph" {
                if let Some(ev) = update
                    .get("collected_evidence")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                {
                    let cid = ev
                        .get("parallel_chain_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0");
                    let task = ev.get("task").and_then(|v| v.as_str()).unwrap_or("");
                    step_key = format!("Evidence_SubGraph:{cid}");
                    display = format!("Evidence: {}", task.chars().take(42).collect::<String>());
                    let sum = ev
                        .get("result_summary")
                        .or_else(|| ev.get("stdout_or_stderr"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !sum.is_empty() {
                        details_parts.push(sum.to_string());
                    }
                }
            } else if node == "web_search" {
                if let Some(ws) = update
                    .get("web_search_results")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                {
                    let sid = ws
                        .get("parallel_search_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0");
                    step_key = format!("web_search:{sid}");
                    let mut st = self.state.lock().await;
                    st.pending_ws_keys.retain(|k| k != &step_key);
                    if let Some(q) = ws.get("query").and_then(|v| v.as_str()) {
                        details_parts.push(q.to_string());
                    }
                }
            } else if node == "security_auditor" {
                let verdict = update
                    .get("security_verdict")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let tier = update
                    .get("rollback_tier")
                    .and_then(|v| v.as_str())
                    .unwrap_or("surgical");
                details_parts.push(format!("Verdict: {verdict} | Tier: {tier}"));
                if let Some(fb) = update.get("security_feedback").and_then(|v| v.as_str()) {
                    details_parts.push(fb.to_string());
                }
            }

            let summary_text: String = update
                .get("current_hypothesis")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    if update.get("current_solution").is_some() {
                        Some("Generated remediation plan".to_string())
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    update
                        .get("security_verdict")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(|| format!("Completed {display}"))
                .chars()
                .take(240)
                .collect();

            let details_text = if details_parts.is_empty() {
                summary_text.clone()
            } else {
                details_parts.join("\n")
            };

            self.send_to(
                SERVER_EVENT_NODE_COMPLETE,
                json!({
                    "node": node,
                    "step_key": step_key,
                    "display_name": display,
                    "result_summary": summary_text,
                    "details": details_text,
                    "expandable": matches!(
                        node,
                        "intake"
                            | "Evidence_SubGraph"
                            | "web_search"
                            | "code_output"
                            | "security_auditor"
                            | "verification_output"
                            | "auto_rollback"
                    ),
                }),
                None,
                None,
            );

            if matches!(
                node,
                "script_runner" | "run_evidence_code" | "verification_runner" | "auto_rollback"
            ) {
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "working"}),
                    None,
                    None,
                );
            }

            // Emit workbench card updates
            let mut st = self.state.lock().await;
            match node {
                "intake" => {
                    if let Some(arr) = update.get("user_facts").and_then(|v| v.as_array()) {
                        for fact in arr {
                            let idx = st.evidence_emitted_count;
                            st.evidence_emitted_count += 1;
                            let txt = fact.as_str().unwrap_or("");
                            self.send_to(
                                SERVER_EVENT_EVIDENCE_UPDATE,
                                json!({
                                    "index": idx,
                                    "category": "user_fact",
                                    "task": "System Fact",
                                    "result_summary": txt,
                                    "code": "",
                                    "raw_output": txt
                                }),
                                None,
                                None,
                            );
                        }
                    }
                }
                "Evidence_SubGraph" => {
                    if let Some(arr) = update.get("collected_evidence").and_then(|v| v.as_array()) {
                        for ev in arr {
                            let idx = st.evidence_emitted_count;
                            st.evidence_emitted_count += 1;
                            self.send_to(
                                SERVER_EVENT_EVIDENCE_UPDATE,
                                json!({
                                    "index": idx,
                                    "category": "evidence",
                                    "task": ev.get("task").and_then(|v| v.as_str()).unwrap_or(""),
                                    "result_summary": ev.get("result_summary").and_then(|v| v.as_str()).unwrap_or(""),
                                    "code": ev.get("code").and_then(|v| v.as_str()).unwrap_or(""),
                                    "raw_output": ev.get("stdout_or_stderr").and_then(|v| v.as_str()).unwrap_or("")
                                }),
                                None,
                                None,
                            );
                        }
                    }
                }
                "web_search" => {
                    if let Some(arr) = update.get("web_search_results").and_then(|v| v.as_array()) {
                        for ws in arr {
                            let idx = st.evidence_emitted_count;
                            st.evidence_emitted_count += 1;
                            let raw = ws.get("result").and_then(|v| v.as_str()).unwrap_or("");
                            let q = ws.get("query").and_then(|v| v.as_str()).unwrap_or("");
                            self.send_to(
                                SERVER_EVENT_EVIDENCE_UPDATE,
                                json!({
                                    "index": idx,
                                    "category": "web_search",
                                    "task": q,
                                    "result_summary": raw.chars().take(300).collect::<String>(),
                                    "code": q,
                                    "raw_output": raw
                                }),
                                None,
                                None,
                            );
                        }
                    }
                }
                "hypothesis_generation" => {
                    if let Some(hyp) = update.get("current_hypothesis").and_then(|v| v.as_str()) {
                        st.current_hyp_index += 1;
                        st.current_hyp_text = hyp.to_string();
                        st.current_sol_index = -1;
                        st.current_sol_text.clear();
                        st.current_script.clear();
                        self.send_to(
                            SERVER_EVENT_HYPOTHESIS_UPDATE,
                            json!({
                                "index": st.current_hyp_index,
                                "text": st.current_hyp_text,
                                "status": "under_process",
                                "solutions": []
                            }),
                            None,
                            None,
                        );
                    }
                }
                "solution_generation" => {
                    if let Some(sol) = update.get("current_solution").and_then(|v| v.as_str()) {
                        st.current_sol_index += 1;
                        st.current_sol_text = sol.to_string();
                        st.current_script.clear();
                        self.send_to(
                            SERVER_EVENT_SOLUTION_UPDATE,
                            json!({
                                "hyp_index": st.current_hyp_index,
                                "sol_index": st.current_sol_index.max(0),
                                "text": st.current_sol_text,
                                "status": "under_process",
                                "script": "",
                                "output": ""
                            }),
                            None,
                            None,
                        );
                    }
                }
                "script_generation" => {
                    if let Some(code) = update.get("ps_code").and_then(|v| v.as_str()) {
                        st.current_script = code.to_string();
                        self.send_to(
                            SERVER_EVENT_SOLUTION_UPDATE,
                            json!({
                                "hyp_index": st.current_hyp_index,
                                "sol_index": st.current_sol_index.max(0),
                                "text": st.current_sol_text,
                                "status": "under_process",
                                "script": st.current_script,
                                "output": ""
                            }),
                            None,
                            None,
                        );
                    }
                }
                "security_auditor" => {
                    if update.get("security_verdict").and_then(|v| v.as_str()) == Some("rejected") {
                        self.send_to(
                            SERVER_EVENT_SOLUTION_UPDATE,
                            json!({
                                "hyp_index": st.current_hyp_index,
                                "sol_index": st.current_sol_index.max(0),
                                "text": st.current_sol_text,
                                "status": "rejected",
                                "script": st.current_script,
                                "output": update.get("security_feedback").and_then(|v| v.as_str()).unwrap_or("Rejected by security audit")
                            }),
                            None,
                            None,
                        );
                    }
                }
                "script_runner" => {
                    if let Some(exec_out) = update.get("execution_output") {
                        let stdout = exec_out.get("stdout").and_then(|v| v.as_str()).unwrap_or("");
                        let stderr = exec_out.get("stderr").and_then(|v| v.as_str()).unwrap_or("");
                        let exit_code = exec_out.get("exit_code").and_then(|v| v.as_i64()).unwrap_or(99);
                        let fatal = exec_out.get("fatal").and_then(|v| v.as_bool()).unwrap_or(false);
                        let succeeded = exit_code == 0 && !fatal;
                        self.send_to(
                            SERVER_EVENT_SOLUTION_UPDATE,
                            json!({
                                "hyp_index": st.current_hyp_index,
                                "sol_index": st.current_sol_index.max(0),
                                "text": st.current_sol_text,
                                "status": if succeeded { "succeeded" } else { "failed" },
                                "script": st.current_script,
                                "output": format!("{stdout}\n{stderr}").trim()
                            }),
                            None,
                            None,
                        );
                    }
                }
                "auto_rollback" => {
                    self.send_to(
                        SERVER_EVENT_HYPOTHESIS_UPDATE,
                        json!({
                            "index": st.current_hyp_index,
                            "text": st.current_hyp_text,
                            "status": "failed",
                            "solutions": []
                        }),
                        None,
                        None,
                    );
                }
                "verification_human_approval" => {
                    if update.get("approved_by_user").and_then(|v| v.as_bool()) == Some(true) {
                        self.send_to(
                            SERVER_EVENT_HYPOTHESIS_UPDATE,
                            json!({
                                "index": st.current_hyp_index.max(0),
                                "text": st.current_hyp_text,
                                "status": "succeeded",
                                "solutions": []
                            }),
                            None,
                            None,
                        );
                    } else if update.get("approved_by_user").and_then(|v| v.as_bool()) == Some(false) {
                        self.send_to(
                            SERVER_EVENT_HYPOTHESIS_UPDATE,
                            json!({
                                "index": st.current_hyp_index.max(0),
                                "text": st.current_hyp_text,
                                "status": "rejected",
                                "solutions": []
                            }),
                            None,
                            None,
                        );
                    }
                }
                _ => {}
            }
            return;
        }

        if event_type == "paused" {
            let pnode = payload.get("node").and_then(|v| v.as_str()).map(|s| s.to_string());
            {
                let mut st = self.state.lock().await;
                st.paused_node = pnode.clone();
                st.current_node = None;
            }
            self.send_to(
                SERVER_EVENT_PAUSED,
                json!({
                    "node": pnode,
                    "reason": payload.get("reason").and_then(|v| v.as_str()).unwrap_or("user_stop_requested"),
                    "disable_resume": payload.get("disable_resume").and_then(|v| v.as_bool()).unwrap_or(false),
                }),
                None,
                None,
            );
            self.send_to(
                SERVER_EVENT_STATUS_CHANGE,
                json!({"status": "waiting_for_user"}),
                None,
                None,
            );
        }
    }

    async fn spawn_graph_task(
        self: &Arc<Self>,
        initial_state: Option<TroubleshooterState>,
        thread_id: String,
    ) {
        let srv = Arc::clone(self);
        let handle = tokio::spawn(async move {
            srv.send_to(SERVER_EVENT_STATUS_CHANGE, json!({"status": "working"}), None, None);
            let runner = {
                let rg = srv.runner.lock().await;
                rg.clone()
            };
            let Some(runner) = runner else {
                return;
            };
            let deps = {
                let st = srv.state.lock().await;
                st.runtime_deps.clone()
            };

            let outcome = match runner
                .run(initial_state, &thread_id, &deps, DEFAULT_RECURSION_LIMIT)
                .await
            {
                Ok(o) => o,
                Err(e) => {
                    srv.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": format!("Diagnostic execution failed: {e}")}),
                        None,
                        None,
                    );
                    let _ = srv
                        .db_manager
                        .update_session_status(&thread_id, "paused", None, None);
                    return;
                }
            };

            if outcome.status == "reboot_requested" {
                let next_phase = outcome
                    .final_state
                    .execution_output
                    .as_ref()
                    .and_then(|o| o.get("phase_index"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1) as usize
                    + 1;
                if let Ok(handshake) = initiate_reboot_handshake(
                    &thread_id,
                    next_phase,
                    &srv.db_manager,
                    deps.session_base_dir.as_deref(),
                    Some(&resolve_app_executable()),
                    srv.reboot_dry_run,
                ) {
                    srv.send_to(
                        SERVER_EVENT_REBOOT_REQUIRED,
                        json!({
                            "thread_id": thread_id,
                            "next_phase": next_phase,
                            "task_name": handshake["task_name"],
                            "agent_reboot_initiated": true,
                        }),
                        None,
                        None,
                    );
                }
                return;
            }

            if outcome.status == "paused" {
                match outcome.paused_node.as_deref() {
                    Some("rollback_infeasible_approval") => {
                        srv.send_to(
                            SERVER_EVENT_AGENT_QUESTION,
                            json!({
                                "id": "rollback_infeasible",
                                "text": "Automatic rollback is infeasible for this action. Proceed anyway?",
                                "buttons": ["Yes", "No"]
                            }),
                            None,
                            None,
                        );
                    }
                    Some("hypothesis_limit_hit") => {
                        srv.send_to(
                            SERVER_EVENT_AGENT_QUESTION,
                            json!({
                                "id": "hypothesis_limit_hit",
                                "text": "Maximum hypothesis attempts reached. Would you like to allow 2 more tries or stop the diagnostic session?",
                                "buttons": ["Allow 2 More Tries", "Stop Session"]
                            }),
                            None,
                            None,
                        );
                    }
                    Some("verification_human_approval") => {
                        srv.send_to(
                            SERVER_EVENT_AGENT_QUESTION,
                            json!({
                                "id": "verification_confirm",
                                "text": "Is your problem solved?",
                                "buttons": ["Solved", "Still broken"]
                            }),
                            None,
                            None,
                        );
                    }
                    _ => {}
                }
                return;
            }

            if outcome.status == "completed" {
                let final_s = outcome.final_state;
                let rb_succeeded = final_s
                    .rollback_output
                    .as_ref()
                    .and_then(|o| o.get("succeeded"))
                    .and_then(|v| v.as_bool())
                    == Some(true);
                if rb_succeeded {
                    let _ = srv
                        .db_manager
                        .update_session_status(&thread_id, "archived", None, None);
                    srv.send_to(
                        SERVER_EVENT_SESSION_END,
                        json!({"summary": "Automatic rollback restored system state.", "success": false}),
                        None,
                        None,
                    );
                } else if final_s.paused_node.as_deref() == Some("rollback_failed_report") {
                    let _ = srv
                        .db_manager
                        .update_session_status(&thread_id, "paused", None, None);
                    let steps: Vec<String> = final_s
                        .feedback_by_user
                        .unwrap_or_default()
                        .lines()
                        .map(|s| s.to_string())
                        .collect();
                    srv.send_to(
                        SERVER_EVENT_SESSION_END,
                        json!({
                            "summary": "Rollback failed; manual recovery required.",
                            "success": false,
                            "recovery_steps": steps
                        }),
                        None,
                        None,
                    );
                } else if final_s.problem_resolved && final_s.approved_by_user == Some(true) {
                    let _ = srv
                        .db_manager
                        .update_session_status(&thread_id, "completed", None, None);
                    srv.send_to(
                        SERVER_EVENT_SESSION_END,
                        json!({"summary": "Problem resolved and verified.", "success": true}),
                        None,
                        None,
                    );
                } else if final_s.proceed_without_rollback_approved == Some(false) {
                    let _ = srv
                        .db_manager
                        .update_session_status(&thread_id, "paused", None, None);
                    srv.send_to(
                        SERVER_EVENT_SESSION_END,
                        json!({
                            "summary": "Stopped: No rollback-capable solution was available or approved for this issue.",
                            "success": false
                        }),
                        None,
                        None,
                    );
                } else {
                    let _ = srv
                        .db_manager
                        .update_session_status(&thread_id, "completed", None, None);
                    srv.send_to(
                        SERVER_EVENT_SESSION_END,
                        json!({
                            "summary": "Diagnostic workflow finished.",
                            "success": final_s.problem_resolved
                        }),
                        None,
                        None,
                    );
                }
            }
        });

        let mut st = self.state.lock().await;
        st.graph_task = Some(handle);
    }

    async fn build_conversation_handler(&self) -> ConversationHandler {
        let st = self.state.lock().await;
        ConversationHandler::new(
            st.runtime_deps.llm.clone(),
            Some(self.db_manager.clone()),
            self.mock_mode || st.runtime_deps.mock_mode,
        )
    }

    fn build_settings_payload(&self) -> Value {
        let cfg = self.db_manager.get_all_config().unwrap_or_default();
        let provider = cfg.get("selected_provider").cloned().unwrap_or_default();
        let mode = cfg
            .get("execution_mode")
            .cloned()
            .unwrap_or_else(|| "cloud".to_string());
        let masked_api = if mode == "cloud" && !provider.is_empty() {
            get_masked_key(&provider)
        } else if mode == "external_local" {
            get_masked_key("external_local")
        } else {
            None
        };
        json!({
            "theme": cfg.get("theme").map(|s| s.as_str()).unwrap_or("black"),
            "approval_mode": cfg.get("approval_mode").map(|s| s.as_str()).unwrap_or("read_auto_write_approval"),
            "execution_mode": mode,
            "selected_provider": provider,
            "selected_model": cfg.get("selected_model").map(|s| s.as_str()).unwrap_or(""),
            "external_endpoint_url": cfg.get("external_endpoint_url").map(|s| s.as_str()).unwrap_or("http://localhost:11434/v1"),
            "web_search_enabled": cfg.get("web_search_enabled").map(|s| s == "true").unwrap_or(true),
            "offline_tier": cfg.get("offline_tier").map(|s| s.as_str()).unwrap_or(""),
            "offline_model_path": cfg.get("offline_model_path").map(|s| s.as_str()).unwrap_or(""),
            "offline_models_dir": cfg.get("offline_models_dir").cloned().unwrap_or_else(|| get_default_models_dir().to_string_lossy().to_string()),
            "terms_accepted": cfg.get("terms_accepted").map(|s| s == "true").unwrap_or(false),
            "terms_accepted_at": cfg.get("terms_accepted_at"),
            "terms_version": cfg.get("terms_version").map(|s| s.as_str()).unwrap_or("1.0"),
            "masked_api_key": masked_api,
            "masked_tavily_key": get_masked_key("tavily"),
        })
    }

    async fn resolve_resume_as_node(&self, question_id: &str) -> Option<&'static str> {
        let paused = {
            let st = self.state.lock().await;
            st.paused_node.clone()
        };
        if question_id == "rollback_infeasible"
            || paused.as_deref() == Some("rollback_infeasible_approval")
        {
            Some("rollback_infeasible_approval")
        } else if question_id == "hypothesis_limit_hit"
            || paused.as_deref() == Some("hypothesis_limit_hit")
        {
            Some("hypothesis_generation")
        } else if question_id == "verification_confirm"
            || paused.as_deref() == Some("verification_human_approval")
        {
            Some("verification_human_approval")
        } else {
            None
        }
    }

    async fn send_sync_state(&self, thread_id: &str, req_id: Option<String>, target: u64) {
        let checkpoint = self.db_manager.load_checkpoint(thread_id).ok().flatten();
        let state_val = checkpoint
            .as_ref()
            .map(|(s, _)| serde_json::to_value(s).unwrap_or_else(|_| json!({})))
            .unwrap_or_else(|| json!({}));
        let conv = self.build_conversation_handler().await;
        let delta = conv.get_uncommitted_delta(thread_id);
        let history = self
            .db_manager
            .get_conversation_log(thread_id)
            .unwrap_or_default();
        let session = self.db_manager.get_session(thread_id).ok().flatten();

        if let Some((s, _)) = checkpoint {
            let mut st = self.state.lock().await;
            st.current_hyp_index = s.hypothesis_history.len() as i64 - 1;
            st.current_hyp_text = s.current_hypothesis.unwrap_or_default();
            st.current_sol_index = s.solution_history.len() as i64 - 1;
            st.current_sol_text = s.current_solution.unwrap_or_default();
            st.current_script = s.ps_code.unwrap_or_default();
            st.evidence_emitted_count =
                (s.user_facts.len() + s.collected_evidence.len() + s.web_search_results.len())
                    as i64;
        }

        self.send_to(
            SERVER_EVENT_SESSION_STATE_SYNC,
            json!({
                "thread_id": thread_id,
                "session": session,
                "state": state_val,
                "conversation_log": history,
                "uncommitted_delta": delta,
            }),
            req_id,
            Some(target),
        );
    }

    async fn start_offline_llama_from_db(
        &self,
        model_path_override: Option<&str>,
        expected_sha_override: Option<&str>,
        preferred_backend_override: Option<&str>,
    ) -> crate::llama_manager::LlamaLaunchResult {
        let hw = detect_hardware(None);
        let manifest_res = self.offline_manifest_manager.afetch_and_verify().await.ok();
        let tier_id = self
            .db_manager
            .get_config("offline_tier", None)
            .ok()
            .flatten()
            .filter(|s| !s.is_empty())
            .or(hw.recommended_offline_tier.clone())
            .unwrap_or_else(|| "vram_4gb".to_string());

        let (ctx_size, extra_args) = manifest_res
            .as_ref()
            .and_then(|mr| self.offline_manifest_manager.get_tier(&mr.manifest, &tier_id))
            .map(|tier| {
                let ctx = tier
                    .get("context")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(8192) as i32;
                let args: Vec<String> = tier
                    .get("server_args")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                (ctx, if args.is_empty() { None } else { Some(args) })
            })
            .unwrap_or((8192, None));

        let mut llama = self.llama_manager.lock().await;
        let model_path = model_path_override
            .map(PathBuf::from)
            .or_else(|| {
                self.db_manager
                    .get_config("offline_model_path", None)
                    .ok()
                    .flatten()
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| llama.models_dir.join("active_model.gguf"));
        let expected_sha = expected_sha_override
            .map(|s| s.to_string())
            .or_else(|| {
                self.db_manager
                    .get_config("offline_model_sha256", None)
                    .ok()
                    .flatten()
            });
        let preferred = preferred_backend_override.unwrap_or(&hw.preferred_backend);

        llama
            .start_with_fallback(
                &model_path,
                preferred,
                None,
                None,
                None,
                expected_sha.as_deref(),
                ctx_size,
                extra_args.as_deref(),
                Duration::from_secs(20),
            )
            .await
    }

    pub async fn aconfigure_llm_from_db(&self) -> Result<()> {
        let mode = self
            .db_manager
            .get_config("execution_mode", None)?
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("FIXAI_EXECUTION_MODE").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| "cloud".to_string());
        let mut model = self
            .db_manager
            .get_config("selected_model", None)?
            .unwrap_or_default();
        let mut provider_id = self
            .db_manager
            .get_config("selected_provider", None)?
            .unwrap_or_default();
        let mut base_url = self
            .db_manager
            .get_config("external_endpoint_url", None)?
            .unwrap_or_default();

        if mode == "cloud" && provider_id.is_empty() {
            provider_id = std::env::var("FIXAI_PROVIDER")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "groq".to_string());
        }
        if mode == "cloud" && provider_id.eq_ignore_ascii_case("groq") {
            if model.is_empty() {
                model = resolve_groq_model();
            }
            if base_url.is_empty() {
                base_url = resolve_groq_base_url();
            }
        }

        if mode == "builtin_offline" {
            let running = self.llama_manager.lock().await.is_running();
            if !running {
                let launch = self.start_offline_llama_from_db(None, None, None).await;
                if !launch.ok {
                    self.send_to(
                        SERVER_EVENT_AGENT_QUESTION,
                        json!({
                            "id": "offline_fallback_failed",
                            "text": format!("Built-in offline engine failed to start: {}", launch.error.unwrap_or_default()),
                            "buttons": launch.ui_actions
                        }),
                        None,
                        None,
                    );
                    return Ok(());
                }
            }
            let (port, api_key) = {
                let llama = self.llama_manager.lock().await;
                (llama.port, llama.api_key.clone().unwrap_or_default())
            };
            let resolved_model = if model.is_empty() {
                "active_model.gguf".to_string()
            } else {
                model
            };
            let client: Arc<dyn ChatClient> = Arc::new(HttpChatClient::from_mode(
                "builtin_offline",
                &resolved_model,
                "",
                &api_key,
                "",
                port,
                0.0,
            )?);
            let mut st = self.state.lock().await;
            st.runtime_deps.llm = Some(client);
            return Ok(());
        }

        if model.is_empty() {
            return Ok(());
        }
        let api_key = if mode == "cloud" && !provider_id.is_empty() {
            resolve_api_key(&provider_id, "")
        } else if mode == "external_local" {
            resolve_api_key("external_local", "")
        } else {
            String::new()
        };
        if mode == "cloud" && api_key.is_empty() {
            return Ok(());
        }
        let client: Arc<dyn ChatClient> = Arc::new(HttpChatClient::from_mode(
            &mode,
            &model,
            &provider_id,
            &api_key,
            &base_url,
            None,
            0.0,
        )?);
        let mut st = self.state.lock().await;
        st.runtime_deps.llm = Some(client);
        Ok(())
    }

    async fn dispatch_client_event(self: &Arc<Self>, env: WSEnvelope, client_id: u64) {
        let ev = env.event_type.as_str();
        let req_id = env.request_id.clone();
        let payload = Value::Object(env.payload);

        let res: Result<()> = async {
            match ev {
            CLIENT_EVENT_INTAKE_CHAT => {
                let parsed: IntakeChatPayload = serde_json::from_value(payload)?;
                if parsed.new_session {
                    self.state.lock().await.intake_thread_id = None;
                }
                let lock = self.db_manager.check_crash_lock(None)?;
                if lock.locked {
                    if let Some(orph) = lock.orphaned_session {
                        self.send_to(
                            SERVER_EVENT_ERROR,
                            json!({
                                "code": "CRASH_LOCK_ACTIVE",
                                "message": "An incomplete active session exists.",
                                "orphaned_thread_id": orph.thread_id
                            }),
                            req_id,
                            Some(client_id),
                        );
                        return Ok(());
                    }
                }
                let tid = {
                    let mut st = self.state.lock().await;
                    let existing = st
                        .intake_thread_id
                        .as_deref()
                        .and_then(|id| self.db_manager.get_session(id).ok().flatten())
                        .map(|s| s.thread_id);
                    if let Some(id) = existing {
                        id
                    } else {
                        let new_id = format!("sess-{}", &Uuid::new_v4().simple().to_string()[..12]);
                        let title: String = parsed.text.chars().take(80).collect();
                        let engine = if self.mock_mode {
                            "mock".to_string()
                        } else {
                            self.db_manager
                                .get_config("execution_mode", Some("cloud"))?
                                .unwrap_or_else(|| "cloud".to_string())
                        };
                        let model = self
                            .db_manager
                            .get_config("selected_model", Some("mock-model"))?
                            .unwrap_or_else(|| "mock-model".to_string());
                        self.db_manager.create_session(
                            &new_id,
                            &title,
                            &engine,
                            &model,
                            Some(&parsed.text),
                            "paused",
                        )?;
                        st.intake_thread_id = Some(new_id.clone());
                        new_id
                    }
                };
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "generating"}),
                    None,
                    None,
                );
                let conv = self.build_conversation_handler().await;
                let turn = conv.handle_intake_message(&tid, &parsed.text).await?;
                if turn.problem_defined {
                    if let Some(ref refined) = turn.refined_problem {
                        let title: String = refined.chars().take(80).collect();
                        self.db_manager.update_session_status(
                            &tid,
                            "paused",
                            Some(refined),
                            Some(&title),
                        )?;
                    }
                }
                self.send_to(
                    SERVER_EVENT_CHAT_REPLY,
                    json!({
                        "text": turn.reply_text,
                        "proposed_delta": ConversationDelta::default(),
                        "proposed_changes_summary": [],
                        "intake_mode": true,
                        "problem_defined": turn.problem_defined,
                        "refined_problem": turn.refined_problem.clone().unwrap_or_default(),
                        "thread_id": tid
                    }),
                    req_id,
                    None,
                );
                if turn.problem_defined {
                    self.send_to(
                        SERVER_EVENT_AGENT_QUESTION,
                        json!({
                            "id": "start_troubleshooting",
                            "text": turn.reply_text,
                            "buttons": ["Start Troubleshooting"],
                            "refined_problem": turn.refined_problem.unwrap_or(parsed.text),
                            "thread_id": tid,
                            "keep_text_silent": true
                        }),
                        None,
                        None,
                    );
                }
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "idle"}),
                    None,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_START => {
                let parsed: StartPayload = serde_json::from_value(payload)?;
                let lock = self.db_manager.check_crash_lock(None)?;
                if lock.locked {
                    if let Some(orph) = lock.orphaned_session {
                        self.send_to(
                            SERVER_EVENT_ERROR,
                            json!({
                                "code": "CRASH_LOCK_ACTIVE",
                                "message": "An incomplete active session exists.",
                                "orphaned_thread_id": orph.thread_id
                            }),
                            req_id,
                            Some(client_id),
                        );
                        return Ok(());
                    }
                }
                let promoted_tid = parsed
                    .thread_id
                    .as_deref()
                    .filter(|id| self.db_manager.get_session(id).ok().flatten().is_some())
                    .map(|s| s.to_string());
                let thread_id = promoted_tid
                    .clone()
                    .unwrap_or_else(|| format!("sess-{}", &Uuid::new_v4().simple().to_string()[..12]));
                let title: String = parsed.problem.chars().take(80).collect();

                if promoted_tid.is_some() {
                    self.db_manager.update_session_status(
                        &thread_id,
                        "active",
                        Some(&parsed.problem),
                        Some(&title),
                    )?;
                } else {
                    let engine = if self.mock_mode {
                        "mock".to_string()
                    } else {
                        self.db_manager
                            .get_config("execution_mode", Some("cloud"))?
                            .unwrap_or_else(|| "cloud".to_string())
                    };
                    let model = self
                        .db_manager
                        .get_config("selected_model", Some("mock-model"))?
                        .unwrap_or_else(|| "mock-model".to_string());
                    self.db_manager.create_session(
                        &thread_id,
                        &title,
                        &engine,
                        &model,
                        Some(&parsed.problem),
                        "active",
                    )?;
                }

                {
                    let mut st = self.state.lock().await;
                    st.active_thread_id = Some(thread_id.clone());
                    st.intake_thread_id = None;
                    st.current_hyp_index = -1;
                    st.current_sol_index = -1;
                    st.current_sol_text.clear();
                    st.current_script.clear();
                    st.evidence_emitted_count = 0;
                    st.pending_ws_keys.clear();
                }
                if let Some(gate) = self.approval_gate.lock().await.as_ref() {
                    gate.cancel_all().await;
                }
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    runner.clear_stop();
                }
                let web_enabled = self
                    .db_manager
                    .get_config("web_search_enabled", Some("false"))?
                    .map(|s| s == "true")
                    .unwrap_or(false);
                let mut initial = TroubleshooterState::new(&thread_id, &parsed.problem);
                initial.web_search_enabled = web_enabled;
                self.spawn_graph_task(Some(initial), thread_id).await;
                Ok(())
            }
            CLIENT_EVENT_STOP => {
                if let Some(gate) = self.approval_gate.lock().await.as_ref() {
                    gate.cancel_all().await;
                }
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    if runner.is_running() {
                        runner.request_stop();
                        return Ok(());
                    }
                }
                let paused = self.state.lock().await.paused_node.clone();
                self.send_to(
                    SERVER_EVENT_PAUSED,
                    json!({"node": paused, "reason": "idle"}),
                    req_id,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_USER_MESSAGE => {
                let parsed: UserMessagePayload = serde_json::from_value(payload)?;
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": "No active troubleshooting session."}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                };
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "generating"}),
                    None,
                    None,
                );
                let state_opt = self
                    .db_manager
                    .load_checkpoint(&tid)
                    .ok()
                    .flatten()
                    .map(|(s, _)| s);
                let conv = self.build_conversation_handler().await;
                let turn = conv
                    .handle_message(&tid, &parsed.text, state_opt.as_ref())
                    .await?;
                self.send_to(
                    SERVER_EVENT_CHAT_REPLY,
                    json!({
                        "text": turn.reply_text,
                        "proposed_delta": turn.proposed_delta,
                        "proposed_changes_summary": turn.proposed_changes_summary
                    }),
                    req_id,
                    None,
                );
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "waiting_for_user"}),
                    None,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_YES_REPLY => {
                let parsed: YesReplyPayload = serde_json::from_value(payload).unwrap_or_default();
                if parsed.question_id == "offline_fallback_failed" {
                    let launch = self
                        .start_offline_llama_from_db(None, None, Some("cpu"))
                        .await;
                    if launch.ok {
                        let _ = self.aconfigure_llm_from_db().await;
                        self.send_to(
                            SERVER_EVENT_CHAT_REPLY,
                            json!({
                                "text": format!("Built-in offline AI restarted in CPU fallback mode on port {}.", launch.port.unwrap_or(0)),
                                "proposed_delta": ConversationDelta::default(),
                                "proposed_changes_summary": []
                            }),
                            req_id,
                            Some(client_id),
                        );
                        self.send_to(
                            SERVER_EVENT_STATUS_CHANGE,
                            json!({"status": "idle"}),
                            None,
                            Some(client_id),
                        );
                    } else {
                        self.send_to(
                            SERVER_EVENT_ERROR,
                            json!({"message": launch.error.unwrap_or_else(|| "CPU retry failed.".to_string())}),
                            req_id,
                            Some(client_id),
                        );
                    }
                    return Ok(());
                }
                if let Some(tid) = parsed.question_id.strip_prefix("crash_lock:") {
                    self.reconcile_orphaned_session(tid, "resume", req_id, client_id)
                        .await;
                    return Ok(());
                }
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    return Ok(());
                };
                let conv = self.build_conversation_handler().await;
                let turn = conv.handle_yes_reply(&tid, &parsed.question_id).await;
                let resume_node = self.resolve_resume_as_node(&parsed.question_id).await;
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    let _ = runner.apply_conversation_delta(&tid, &turn.proposed_delta, resume_node);
                    runner.clear_stop();
                }
                self.db_manager
                    .update_session_status(&tid, "active", None, None)?;
                self.send_to(SERVER_EVENT_RESUMED, json!({}), req_id, None);
                self.spawn_graph_task(None, tid).await;
                Ok(())
            }
            CLIENT_EVENT_NO_REPLY => {
                let parsed: NoReplyPayload = serde_json::from_value(payload).unwrap_or_default();
                if let Some(tid) = parsed.question_id.strip_prefix("crash_lock:") {
                    self.reconcile_orphaned_session(tid, "rollback", req_id, client_id)
                        .await;
                    return Ok(());
                }
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    return Ok(());
                };
                if parsed.question_id == "hypothesis_limit_hit" {
                    self.db_manager
                        .update_session_status(&tid, "archived", None, None)?;
                    self.send_to(
                        SERVER_EVENT_SESSION_END,
                        json!({"summary": "Session stopped after reaching hypothesis limit.", "success": false}),
                        req_id,
                        None,
                    );
                    return Ok(());
                }
                let conv = self.build_conversation_handler().await;
                let turn = conv
                    .handle_no_reply(&tid, &parsed.question_id, &parsed.reason)
                    .await;
                let resume_node = self.resolve_resume_as_node(&parsed.question_id).await;
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    let _ = runner.apply_conversation_delta(&tid, &turn.proposed_delta, resume_node);
                    runner.clear_stop();
                }
                self.db_manager
                    .update_session_status(&tid, "active", None, None)?;
                self.send_to(SERVER_EVENT_RESUMED, json!({}), req_id, None);
                self.spawn_graph_task(None, tid).await;
                Ok(())
            }
            CLIENT_EVENT_RESUME_WITH_CHANGES => {
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    return Ok(());
                };
                let conv = self.build_conversation_handler().await;
                let delta = conv.get_uncommitted_delta(&tid);
                let resume_node = self.resolve_resume_as_node("").await;
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    if let Some(ref d) = delta {
                        let _ = runner.apply_conversation_delta(&tid, d, resume_node);
                    }
                    runner.clear_stop();
                }
                self.db_manager
                    .update_session_status(&tid, "active", None, None)?;
                self.send_to(SERVER_EVENT_RESUMED, json!({}), req_id, None);
                self.spawn_graph_task(None, tid).await;
                Ok(())
            }
            CLIENT_EVENT_RESUME_WITHOUT_CHANGES => {
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    return Ok(());
                };
                let _ = self.db_manager.clear_conversation_delta(&tid);
                if let Some(gate) = self.approval_gate.lock().await.as_ref() {
                    gate.cancel_all().await;
                }
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    runner.clear_stop();
                }
                self.db_manager
                    .update_session_status(&tid, "active", None, None)?;
                self.send_to(SERVER_EVENT_RESUMED, json!({}), req_id, None);
                self.spawn_graph_task(None, tid).await;
                Ok(())
            }
            CLIENT_EVENT_PROBLEM_SOLVED => {
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    return Ok(());
                };
                let conv = self.build_conversation_handler().await;
                conv.record_turn(&tid, "user", "Solved");
                let delta = ConversationDelta {
                    decision: Some("approved".to_string()),
                    ..Default::default()
                };
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    let _ = runner.apply_conversation_delta(
                        &tid,
                        &delta,
                        Some("verification_human_approval"),
                    );
                    runner.clear_stop();
                }
                self.spawn_graph_task(None, tid).await;
                Ok(())
            }
            CLIENT_EVENT_PROBLEM_NOT_SOLVED => {
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    return Ok(());
                };
                let reason = payload
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("User reported issue still broken")
                    .to_string();
                let conv = self.build_conversation_handler().await;
                conv.record_turn(&tid, "user", &format!("Still broken ({reason})"));
                let delta = ConversationDelta {
                    decision: Some("rejected".to_string()),
                    decision_reason: Some(reason),
                    ..Default::default()
                };
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    let _ = runner.apply_conversation_delta(
                        &tid,
                        &delta,
                        Some("verification_human_approval"),
                    );
                    runner.clear_stop();
                }
                self.spawn_graph_task(None, tid).await;
                Ok(())
            }
            CLIENT_EVENT_HARDWARE_QUERY => {
                let hw = detect_hardware(None);
                let manifest_res = self.offline_manifest_manager.afetch_and_verify().await?;
                let tier_meta = self
                    .offline_manifest_manager
                    .select_tier_for_hardware(&manifest_res.manifest, &hw);
                let mut hw_val = serde_json::to_value(&hw)?;
                if let Some(obj) = hw_val.as_object_mut() {
                    obj.insert(
                        "offline_tier_details".to_string(),
                        tier_meta.map(Value::Object).unwrap_or(Value::Null),
                    );
                    obj.insert(
                        "offline_manifest_verified".to_string(),
                        Value::Bool(manifest_res.verified),
                    );
                    obj.insert(
                        "offline_manifest_source".to_string(),
                        Value::String(manifest_res.source),
                    );
                    obj.insert(
                        "offline_manifest_guidance".to_string(),
                        manifest_res
                            .guidance
                            .map(Value::String)
                            .unwrap_or(Value::Null),
                    );
                    obj.insert(
                        "offline_models_dir".to_string(),
                        Value::String(
                            self.db_manager
                                .get_config("offline_models_dir", None)?
                                .unwrap_or_else(|| {
                                    get_default_models_dir().to_string_lossy().to_string()
                                }),
                        ),
                    );
                }
                self.send_to(SERVER_EVENT_HARDWARE_INFO, hw_val, req_id, Some(client_id));
                Ok(())
            }
            CLIENT_EVENT_DETECT_EXTERNAL_SERVERS => {
                let servers = self.external_llm_manager.adetect_running_servers().await;
                self.send_to(
                    SERVER_EVENT_EXTERNAL_SERVERS,
                    json!({"servers": servers}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_CATALOG_FETCH => {
                let (load_res, providers, filtered_catalog) = {
                    let mgr = self.models_dev_manager.lock().await;
                    let r = mgr.aget_catalog(false).await?;
                    let filtered_raw = filter_text_catalog(&r.catalog);
                    let provs = mgr.list_providers(&filtered_raw, true);
                    let mut cat_map = Map::new();
                    for p in &provs {
                        if let Some(pid) = p.get("id").and_then(|v| v.as_str()) {
                            if let Some(entry) = filtered_raw.get(pid) {
                                cat_map.insert(pid.to_string(), entry.clone());
                            }
                        }
                    }
                    (r.source, provs, Value::Object(cat_map))
                };
                self.send_to(
                    SERVER_EVENT_CATALOG_DATA,
                    json!({
                        "source": load_res,
                        "providers": providers,
                        "catalog": filtered_catalog
                    }),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_SMOKE_TEST => {
                let parsed: SmokeTestPayload = serde_json::from_value(payload)?;
                let mut port = parsed.port;
                let mut api_key = parsed.api_key.clone();
                let model_name = parsed.model.clone();
                if parsed.mode == "builtin_offline" && port.is_none() {
                    let running = self.llama_manager.lock().await.is_running();
                    if !running {
                        let launch = self.start_offline_llama_from_db(None, None, None).await;
                        if !launch.ok {
                            self.send_to(
                                SERVER_EVENT_SMOKE_TEST_RESULT,
                                json!({"ok": false, "latency_ms": 0.0, "response_preview": "", "error": launch.error}),
                                req_id,
                                Some(client_id),
                            );
                            return Ok(());
                        }
                    }
                    let llama = self.llama_manager.lock().await;
                    port = llama.port;
                    api_key = llama.api_key.clone().unwrap_or_default();
                }
                let mut result = arun_smoke_test(
                    &parsed.mode,
                    &model_name,
                    &parsed.provider_id,
                    &api_key,
                    &parsed.base_url,
                    port,
                    15,
                )
                .await;
                let tav_key = parsed.tavily_key.trim();
                if result.ok && parsed.web_search_enabled && !tav_key.is_empty() {
                    let tav_res = arun_tavily_smoke_test(tav_key, 10).await;
                    if !tav_res.ok {
                        result = SmokeTestResult {
                            ok: false,
                            latency_ms: ((result.latency_ms + tav_res.latency_ms) * 100.0).round()
                                / 100.0,
                            response_preview: String::new(),
                            error: Some(format!(
                                "Tavily API smoke test failed: {}",
                                tav_res.error.unwrap_or_default()
                            )),
                        };
                    }
                }
                self.send_to(
                    SERVER_EVENT_SMOKE_TEST_RESULT,
                    serde_json::to_value(result)?,
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_SAVE_ONBOARDING_CONFIG => {
                let parsed: SaveOnboardingConfigPayload = serde_json::from_value(payload)?;
                self.db_manager.set_config("theme", &parsed.theme)?;
                self.db_manager.set_config(
                    "terms_accepted",
                    if parsed.terms_accepted { "true" } else { "false" },
                )?;
                if parsed.terms_accepted {
                    if self
                        .db_manager
                        .get_config("terms_accepted_at", None)?
                        .is_none()
                    {
                        self.db_manager
                            .set_config("terms_accepted_at", &Utc::now().to_rfc3339())?;
                    }
                    self.db_manager
                        .set_config("terms_version", &parsed.terms_version)?;
                }
                self.db_manager.set_config("execution_mode", &parsed.mode)?;
                self.db_manager
                    .set_config("selected_provider", &parsed.provider_id)?;
                self.db_manager.set_config("selected_model", &parsed.model)?;
                if !parsed.base_url.trim().is_empty() {
                    let allow_loopback = parsed.mode != "cloud";
                    validate_outbound_url(&parsed.base_url, allow_loopback)?;
                }
                self.db_manager
                    .set_config("external_endpoint_url", &parsed.base_url)?;
                self.db_manager.set_config(
                    "web_search_enabled",
                    if parsed.web_search_enabled {
                        "true"
                    } else {
                        "false"
                    },
                )?;
                if !parsed.offline_tier.is_empty() {
                    self.db_manager
                        .set_config("offline_tier", &parsed.offline_tier)?;
                }
                if !parsed.offline_model_path.is_empty() {
                    let safe_model_path = validate_offline_path_within_app_data(
                        Path::new(&parsed.offline_model_path),
                        "offline_model_path",
                    )?;
                    self.db_manager.set_config(
                        "offline_model_path",
                        &safe_model_path.to_string_lossy(),
                    )?;
                }
                if !parsed.api_key.is_empty() {
                    let target = if parsed.mode == "cloud" {
                        parsed.provider_id.as_str()
                    } else {
                        "external_local"
                    };
                    if !target.is_empty() {
                        if let Err(e) = write_api_key(target, &parsed.api_key) {
                            tracing::warn!("Failed to store API key for '{target}': {e}");
                        }
                    }
                }
                if !parsed.tavily_key.is_empty() {
                    if let Err(e) = write_api_key("tavily", &parsed.tavily_key) {
                        tracing::warn!("Failed to store Tavily API key: {e}");
                    }
                }
                if !self.mock_mode {
                    let _ = self.aconfigure_llm_from_db().await;
                }
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "idle"}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_SET_THEME => {
                let parsed: SetThemePayload = serde_json::from_value(payload)?;
                if matches!(parsed.theme.as_str(), "light" | "grey" | "black") {
                    self.db_manager.set_config("theme", &parsed.theme)?;
                }
                self.send_to(
                    SERVER_EVENT_SETTINGS_DATA,
                    self.build_settings_payload(),
                    req_id,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_GET_SETTINGS => {
                self.send_to(
                    SERVER_EVENT_SETTINGS_DATA,
                    self.build_settings_payload(),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_DELETE_API_KEY => {
                let parsed: DeleteApiKeyPayload = serde_json::from_value(payload)?;
                let deleted = delete_api_key(&parsed.provider);
                let mut data = self.build_settings_payload();
                if let Some(obj) = data.as_object_mut() {
                    obj.insert("deleted_provider".to_string(), Value::String(parsed.provider));
                    obj.insert("deleted".to_string(), Value::Bool(deleted));
                }
                self.send_to(SERVER_EVENT_SETTINGS_DATA, data, req_id, Some(client_id));
                Ok(())
            }
            CLIENT_EVENT_SAVE_WEB_SEARCH_SETTINGS => {
                let parsed: SaveWebSearchSettingsPayload = serde_json::from_value(payload)?;
                let tav_key = parsed.tavily_key.trim();
                if parsed.web_search_enabled && !tav_key.is_empty() {
                    let tav_res = arun_tavily_smoke_test(tav_key, 10).await;
                    if !tav_res.ok {
                        let mut err_p = self.build_settings_payload();
                        if let Some(obj) = err_p.as_object_mut() {
                            obj.insert("search_ok".to_string(), Value::Bool(false));
                            obj.insert(
                                "search_error".to_string(),
                                Value::String(format!(
                                    "Tavily API smoke test failed: {}",
                                    tav_res.error.unwrap_or_default()
                                )),
                            );
                        }
                        self.send_to(SERVER_EVENT_SETTINGS_DATA, err_p, req_id, Some(client_id));
                        return Ok(());
                    }
                }
                self.db_manager.set_config(
                    "web_search_enabled",
                    if parsed.web_search_enabled {
                        "true"
                    } else {
                        "false"
                    },
                )?;
                if !tav_key.is_empty() {
                    let _ = write_api_key("tavily", tav_key);
                }
                let mut ok_p = self.build_settings_payload();
                if let Some(obj) = ok_p.as_object_mut() {
                    obj.insert("search_ok".to_string(), Value::Bool(true));
                }
                self.send_to(SERVER_EVENT_SETTINGS_DATA, ok_p, req_id, Some(client_id));
                Ok(())
            }
            CLIENT_EVENT_DOWNLOAD_OFFLINE_ASSETS => {
                let parsed: DownloadOfflineAssetsPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                self.handle_download_offline_assets(parsed, req_id, client_id)
                    .await;
                Ok(())
            }
            CLIENT_EVENT_UPGRADE_OFFLINE_MODEL => {
                let parsed: UpgradeOfflineModelPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                self.handle_upgrade_offline_model(parsed, req_id, client_id)
                    .await;
                Ok(())
            }
            CLIENT_EVENT_CHECK_OFFLINE_MODEL_UPDATE => {
                self.handle_check_offline_model_update(req_id, client_id)
                    .await;
                Ok(())
            }
            CLIENT_EVENT_SHUTDOWN => {
                self.shutdown_flag.store(true, Ordering::SeqCst);
                self.shutdown_notify.notify_waiters();
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "idle"}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_RECONCILE_SESSION => {
                let parsed: ReconcileSessionPayload = serde_json::from_value(payload)?;
                self.reconcile_orphaned_session(&parsed.thread_id, &parsed.action, req_id, client_id)
                    .await;
                Ok(())
            }
            CLIENT_EVENT_LIST_SESSIONS => {
                let sessions = self.db_manager.list_sessions()?;
                self.send_to(
                    SERVER_EVENT_SESSIONS_LIST,
                    json!({"sessions": sessions}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_LOAD_SESSION => {
                let tid = payload
                    .get("thread_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if self.db_manager.get_session(tid)?.is_none() {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": format!("Session not found: {tid}")}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                }
                self.state.lock().await.active_thread_id = Some(tid.to_string());
                self.send_sync_state(tid, req_id, client_id).await;
                Ok(())
            }
            CLIENT_EVENT_DELETE_SESSION => {
                let tid = payload
                    .get("thread_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let (sdir, pdir) = {
                    let st = self.state.lock().await;
                    (
                        st.runtime_deps.session_base_dir.clone(),
                        st.runtime_deps.program_data_dir.clone(),
                    )
                };
                let deleted =
                    self.db_manager
                        .delete_session(tid, sdir.as_deref(), pdir.as_deref())?;
                {
                    let mut st = self.state.lock().await;
                    if st.active_thread_id.as_deref() == Some(tid) {
                        st.active_thread_id = None;
                    }
                }
                self.send_to(
                    SERVER_EVENT_SESSIONS_LIST,
                    json!({"deleted": deleted, "sessions": self.db_manager.list_sessions()?}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_SYNC_SESSION_STATE => {
                let parsed: SyncSessionStatePayload = serde_json::from_value(payload)?;
                self.send_sync_state(&parsed.thread_id, req_id, client_id)
                    .await;
                Ok(())
            }
            CLIENT_EVENT_CLOSE_CHECK => {
                let active_node = self.state.lock().await.current_node.clone();
                let is_running = self
                    .runner
                    .lock()
                    .await
                    .as_ref()
                    .map(|r| r.is_running())
                    .unwrap_or(false);
                let blocking_repair = is_running
                    && matches!(
                        active_node.as_deref(),
                        Some("script_runner") | Some("auto_rollback")
                    );
                let reason = if blocking_repair {
                    Some("A repair script is currently running on your system. Please wait for it to complete to ensure system stability.")
                } else if is_running {
                    Some("Waiting for the current diagnostic check to finish...")
                } else {
                    None
                };
                if let Some(r) = reason {
                    self.send_to(
                        SERVER_EVENT_CLOSE_WARNING,
                        json!({"reason": r, "blocking_repair": blocking_repair}),
                        None,
                        Some(client_id),
                    );
                }
                self.send_to(
                    SERVER_EVENT_CLOSE_STATUS,
                    json!({
                        "can_close": !blocking_repair,
                        "blocking_repair": blocking_repair,
                        "is_running": is_running,
                        "active_node": active_node,
                        "reason": reason
                    }),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_SUBSCRIBE => {
                {
                    let mut subs = self.stats_subscribers.lock().expect("stats_subscribers lock");
                    subs.insert(client_id);
                }
                let (snap, _events) = self.stats_service.snapshot_now(false).await;
                self.send_to(
                    SERVER_EVENT_STATS_UPDATE,
                    serde_json::to_value(&snap)?,
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_UNSUBSCRIBE => {
                let mut subs = self.stats_subscribers.lock().expect("stats_subscribers lock");
                subs.remove(&client_id);
                Ok(())
            }
            CLIENT_EVENT_STATS_SNAPSHOT => {
                let parsed: crate::protocol::StatsSnapshotPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let (snap, events) = self
                    .stats_service
                    .snapshot_now(parsed.include_processes)
                    .await;
                self.send_to(
                    SERVER_EVENT_STATS_UPDATE,
                    serde_json::to_value(&snap)?,
                    req_id,
                    Some(client_id),
                );
                for ev in events {
                    let event_name = if ev.kind == "resolved" {
                        SERVER_EVENT_STATS_ALARM_RESOLVED
                    } else {
                        SERVER_EVENT_STATS_ALARM_TRIGGERED
                    };
                    self.send_to(event_name, serde_json::to_value(&ev)?, None, None);
                }
                Ok(())
            }
            CLIENT_EVENT_STATS_HISTORY => {
                let history = self.stats_service.history().await;
                self.send_to(
                    SERVER_EVENT_STATS_HISTORY_DATA,
                    json!({"samples": history}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_GET_ALARMS => {
                let statuses = self.stats_service.list_alarm_statuses().await;
                self.send_to(
                    SERVER_EVENT_STATS_ALARMS_DATA,
                    json!({"alarms": statuses}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_SET_ALARM => {
                let rule: AlarmRule = serde_json::from_value(payload)?;
                self.stats_service.upsert_alarm_rule(rule).await?;
                let statuses = self.stats_service.list_alarm_statuses().await;
                self.send_to(
                    SERVER_EVENT_STATS_ALARMS_DATA,
                    json!({"alarms": statuses}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_DELETE_ALARM => {
                let parsed: crate::protocol::StatsDeleteAlarmPayload =
                    serde_json::from_value(payload)?;
                let deleted = self.stats_service.delete_alarm_rule(&parsed.rule_id).await?;
                let statuses = self.stats_service.list_alarm_statuses().await;
                self.send_to(
                    SERVER_EVENT_STATS_ALARMS_DATA,
                    json!({"deleted": deleted, "alarms": statuses}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_GET_ALARM_HISTORY => {
                let parsed: crate::protocol::StatsAlarmHistoryPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let events = self.stats_service.list_alarm_events(parsed.limit);
                self.send_to(
                    SERVER_EVENT_STATS_ALARM_HISTORY,
                    json!({"events": events}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_SUMMARY => {
                let summary = self.stats_service.summary().await;
                self.send_to(
                    SERVER_EVENT_STATS_SUMMARY_DATA,
                    serde_json::to_value(&summary)?,
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_EXPORT => {
                let parsed: crate::protocol::StatsExportPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let normalized_fmt = parsed.format.trim().to_lowercase();
                let data = self.stats_service.export_history(&normalized_fmt).await?;
                self.send_to(
                    SERVER_EVENT_STATS_EXPORT_DATA,
                    json!({
                        "format": if normalized_fmt.is_empty() { "json" } else { normalized_fmt.as_str() },
                        "data": data
                    }),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_SET_ALARM_ENABLED => {
                let parsed: crate::protocol::StatsSetAlarmEnabledPayload =
                    serde_json::from_value(payload)?;
                let updated = self
                    .stats_service
                    .set_alarm_enabled(&parsed.rule_id, parsed.enabled)
                    .await?;
                let statuses = self.stats_service.list_alarm_statuses().await;
                self.send_to(
                    SERVER_EVENT_STATS_ALARMS_DATA,
                    json!({"updated": updated, "alarms": statuses}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_RESET_ALARMS => {
                self.stats_service.reset_default_alarms().await?;
                let statuses = self.stats_service.list_alarm_statuses().await;
                self.send_to(
                    SERVER_EVENT_STATS_ALARMS_DATA,
                    json!({"reset": true, "alarms": statuses}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_STATS_DIAGNOSTICS_CONTEXT => {
                let ctx = self.stats_service.diagnostic_context().await;
                self.send_to(
                    SERVER_EVENT_STATS_DIAGNOSTICS_CONTEXT_DATA,
                    ctx,
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_SET_APPROVAL_MODE => {
                let parsed: crate::protocol::SetApprovalModePayload =
                    serde_json::from_value(payload)?;
                let mode = ApprovalMode::parse(&parsed.mode);
                self.db_manager
                    .set_config("approval_mode", mode.as_str())?;
                if let Some(gate) = self.approval_gate.lock().await.as_ref() {
                    gate.set_mode(mode).await;
                }
                self.send_to(
                    SERVER_EVENT_SETTINGS_DATA,
                    self.build_settings_payload(),
                    req_id,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_GET_OPEN_EXPOSURES => {
                let parsed: crate::protocol::OpenExposuresPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let list = self.db_manager.list_open_exposures(parsed.only_open)?;
                self.send_to(
                    SERVER_EVENT_OPEN_EXPOSURES_DATA,
                    json!({"exposures": list}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_CLOSE_EXPOSURE => {
                let parsed: crate::protocol::CloseExposurePayload =
                    serde_json::from_value(payload)?;
                let all = self.db_manager.list_open_exposures(false)?;
                let Some(record) = all.into_iter().find(|r| r.exposure_id == parsed.exposure_id)
                else {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": format!("Exposure record {} not found.", parsed.exposure_id)}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                };
                let reclose_script = record.reclose_commands.join("\n");
                if reclose_script.trim().is_empty() {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": "No re-close commands recorded for this exposure."}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                }
                let gate_opt = self.approval_gate.lock().await.clone();
                let deps = self.state.lock().await.runtime_deps.clone();
                let approved = if let Some(gate) = gate_opt {
                    let mode = gate.mode().await;
                    let assessment = verify_and_explain_command(
                        &reclose_script,
                        "close_exposure",
                        mode,
                        deps.llm.as_deref(),
                        deps.mock_mode,
                    )
                    .await;
                    if assessment.blocked {
                        self.send_to(
                            SERVER_EVENT_ERROR,
                            json!({"message": assessment.block_reason.unwrap_or_else(|| "Re-close command blocked by guardrails.".to_string())}),
                            req_id,
                            Some(client_id),
                        );
                        return Ok(());
                    }
                    gate.request_approval(&record.thread_id, assessment)
                        .await
                        .approved
                } else {
                    false
                };
                if !approved {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": "Re-close command was denied or cancelled."}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                }
                let res = crate::runner::run_phase_with_watchdog(
                    crate::runner::build_shell_command(&reclose_script),
                    1,
                    1,
                    deps.phase_timeout.min(120.0),
                    Some(&reclose_script),
                    None,
                    false,
                    deps.subprocess_executor.as_ref(),
                )
                .await;
                let now_ms = chrono::Utc::now().timestamp_millis();
                match res {
                    Ok(pr) if pr.exit_code == 0 && !pr.fatal => {
                        let _ = self.db_manager.mark_exposure_status(
                            &record.exposure_id,
                            "closed",
                            "Re-close commands completed cleanly.",
                            Some(now_ms),
                        );
                    }
                    Ok(pr) => {
                        let _ = self.db_manager.mark_exposure_status(
                            &record.exposure_id,
                            "failed",
                            &format!("Re-close exited {}: {}", pr.exit_code, pr.stderr),
                            None,
                        );
                    }
                    Err(e) => {
                        let _ = self.db_manager.mark_exposure_status(
                            &record.exposure_id,
                            "failed",
                            &format!("Re-close error: {e}"),
                            None,
                        );
                    }
                }
                let list = self.db_manager.list_open_exposures(true)?;
                self.send_to(
                    SERVER_EVENT_OPEN_EXPOSURES_DATA,
                    json!({"exposures": list}),
                    req_id,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_COMPACT_MEMORY => {
                let parsed: crate::protocol::CompactMemoryPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let active_tid = {
                    let st = self.state.lock().await;
                    parsed
                        .thread_id
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| st.active_thread_id.clone())
                        .or_else(|| st.intake_thread_id.clone())
                };
                let Some(tid) = active_tid else {
                    self.send_to(
                        SERVER_EVENT_COMPACTION_DATA,
                        json!({"thread_id": Value::Null, "compaction": Value::Null, "did_compact": false}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                };
                let handler = self.build_conversation_handler().await;
                let win = handler.compact_now(&tid, &parsed.problem_hint).await?;
                self.send_to(
                    SERVER_EVENT_COMPACTION_DATA,
                    json!({
                        "thread_id": tid,
                        "compaction": win.as_ref().and_then(|w| w.compaction.clone()),
                        "did_compact": win.as_ref().map(|w| w.did_compact).unwrap_or(false),
                        "estimated_tokens": win.as_ref().map(|w| w.estimated_tokens).unwrap_or(0),
                    }),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_GET_COMPACTION => {
                let parsed: crate::protocol::GetCompactionPayload =
                    serde_json::from_value(payload)?;
                let compaction = self
                    .db_manager
                    .get_conversation_compaction(&parsed.thread_id)?
                    .and_then(|(_, raw, _)| serde_json::from_str::<Value>(&raw).ok());
                self.send_to(
                    SERVER_EVENT_COMPACTION_DATA,
                    json!({
                        "thread_id": parsed.thread_id,
                        "compaction": compaction,
                        "did_compact": false,
                    }),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_GET_EVAL_RESULTS => {
                let parsed: crate::protocol::GetEvalResultsPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let results = self
                    .db_manager
                    .list_eval_results(parsed.thread_id.as_deref(), parsed.limit)?;
                self.send_to(
                    SERVER_EVENT_EVAL_RESULTS_DATA,
                    json!({
                        "results": results,
                        "langsmith_active": crate::langsmith::global_tracer().is_some(),
                    }),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_RUN_JUDGE_EVAL => {
                let parsed: crate::protocol::RunJudgeEvalPayload =
                    serde_json::from_value(payload)?;
                let Some((state, _)) = self.db_manager.load_checkpoint(&parsed.thread_id)? else {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": format!("No checkpoint found for session {}.", parsed.thread_id)}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                };
                let deps = self.state.lock().await.runtime_deps.clone();
                let Some(ref llm) = deps.llm else {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": "No LLM configured to run judge evaluation."}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                };
                let scores = crate::evaluators::evaluate_with_judge(
                    &state,
                    if state.problem_resolved { "completed" } else { "paused" },
                    &[],
                    llm.as_ref(),
                )
                .await?;
                let now_ms = chrono::Utc::now().timestamp_millis();
                for s in &scores {
                    let row = crate::db::EvalResultRow {
                        eval_id: format!("{}:{}", parsed.thread_id, s.evaluator),
                        thread_id: parsed.thread_id.clone(),
                        trace_id: None,
                        evaluator: s.evaluator.clone(),
                        score: s.score,
                        passed: s.passed,
                        comment: s.comment.clone(),
                        details_json: serde_json::to_string(&s.details).unwrap_or_else(|_| "{}".to_string()),
                        created_at_ms: now_ms,
                    };
                    let _ = self.db_manager.record_eval_result(&row);
                }
                let results = self.db_manager.list_eval_results(None, 50)?;
                self.send_to(
                    SERVER_EVENT_EVAL_RESULTS_DATA,
                    json!({
                        "results": results,
                        "langsmith_active": crate::langsmith::global_tracer().is_some(),
                    }),
                    req_id,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_GET_AGENT_MEMORY => {
                let parsed: crate::protocol::GetAgentMemoryPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let memories = self.db_manager.list_agent_memory(
                    parsed.os_name.as_deref(),
                    parsed.kind.as_deref(),
                    parsed.limit,
                )?;
                self.send_to(
                    SERVER_EVENT_AGENT_MEMORY_DATA,
                    json!({"memories": memories}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_DELETE_AGENT_MEMORY => {
                let parsed: crate::protocol::DeleteAgentMemoryPayload =
                    serde_json::from_value(payload)?;
                let _ = self.db_manager.delete_agent_memory(&parsed.memory_id)?;
                let memories = self.db_manager.list_agent_memory(None, None, 100)?;
                self.send_to(
                    SERVER_EVENT_AGENT_MEMORY_DATA,
                    json!({"memories": memories}),
                    req_id,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_SUBMIT_USER_FEEDBACK => {
                let parsed: crate::protocol::SubmitUserFeedbackPayload =
                    serde_json::from_value(payload)?;
                let clamped = if parsed.score.is_finite() {
                    parsed.score.clamp(0.0, 1.0)
                } else {
                    anyhow::bail!("Feedback score must be a finite number in 0.0..=1.0.");
                };
                let safe_comment = crate::langsmith::redact_langsmith_text(&parsed.comment, &[]);
                let now_ms = chrono::Utc::now().timestamp_millis();
                let eval_row = crate::db::EvalResultRow {
                    eval_id: format!("{}:user_feedback", parsed.thread_id),
                    thread_id: parsed.thread_id.clone(),
                    trace_id: parsed.trace_id.clone(),
                    evaluator: "user_feedback".to_string(),
                    score: clamped,
                    passed: clamped >= 0.5,
                    comment: safe_comment.clone(),
                    details_json: json!({"source": "human_ui"}).to_string(),
                    created_at_ms: now_ms,
                };
                self.db_manager.record_eval_result(&eval_row)?;
                if !safe_comment.trim().is_empty() {
                    let kind = if clamped >= 0.5 {
                        crate::agent_memory::MemoryKind::KnownFix
                    } else {
                        crate::agent_memory::MemoryKind::FailedAttempt
                    };
                    let _ = crate::agent_memory::AgentMemoryStore::new().remember(
                        &self.db_manager,
                        kind,
                        std::env::consts::OS,
                        &format!("user-feedback-{}", parsed.thread_id),
                        &safe_comment,
                        vec!["user-feedback".to_string()],
                        Some(&parsed.thread_id),
                    );
                }
                if let Some(ref tid) = parsed.trace_id {
                    if let Ok(run_uuid) = uuid::Uuid::parse_str(tid) {
                        crate::langsmith::post_global_feedback(
                            run_uuid,
                            "user_feedback",
                            clamped,
                            &safe_comment,
                        )
                        .await;
                    }
                }
                self.send_to(
                    SERVER_EVENT_FEEDBACK_ACK,
                    json!({"ok": true, "thread_id": parsed.thread_id, "score": clamped}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_COMMAND_APPROVAL_RESPONSE => {
                let parsed: crate::protocol::CommandApprovalResponsePayload =
                    serde_json::from_value(payload)?;
                let handled = if let Some(gate) = self.approval_gate.lock().await.as_ref() {
                    gate.respond(
                        &parsed.approval_id,
                        CommandApprovalDecision {
                            approved: parsed.approved,
                            reason: parsed.reason,
                        },
                    )
                    .await
                } else {
                    false
                };
                if !handled {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": format!("No pending command approval found for id {}", parsed.approval_id)}),
                        req_id,
                        Some(client_id),
                    );
                }
                Ok(())
            }
            CLIENT_EVENT_GET_APPROVAL_HISTORY => {
                let parsed: crate::protocol::ApprovalHistoryPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let entries = self.db_manager.list_command_approvals(parsed.limit)?;
                self.send_to(
                    SERVER_EVENT_COMMAND_APPROVAL_HISTORY_DATA,
                    json!({"entries": entries}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            other => {
                self.send_to(
                    SERVER_EVENT_ERROR,
                    json!({"message": format!("Unsupported event type: {other}")}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            }
        }.await;

        if let Err(e) = res {
            self.send_to(
                SERVER_EVENT_ERROR,
                json!({"message": e.to_string()}),
                env.request_id,
                Some(client_id),
            );
        }
    }

    async fn reconcile_orphaned_session(
        self: &Arc<Self>,
        thread_id: &str,
        action: &str,
        req_id: Option<String>,
        client_id: u64,
    ) {
        if action == "resume" {
            let _ = self
                .db_manager
                .reconcile_orphaned_session(thread_id, "resume");
            let sdir = {
                let mut st = self.state.lock().await;
                st.active_thread_id = Some(thread_id.to_string());
                st.runtime_deps.session_base_dir.clone()
            };
            let _ = prepare_post_reboot_resume(&self.db_manager, thread_id, sdir.as_deref());
            self.send_sync_state(thread_id, req_id, client_id).await;
            self.spawn_graph_task(None, thread_id.to_string()).await;
            return;
        }
        if action == "rollback" {
            let mut rollback_err: Option<String> = None;
            if let Ok(Some((s, _))) = self.db_manager.load_checkpoint(thread_id) {
                if let Some(rb_code) = s.rollback_code.as_deref().filter(|c| !c.trim().is_empty()) {
                    let deps = self.state.lock().await.runtime_deps.clone();
                    match crate::nodes::authorize_command_execution(
                        thread_id,
                        "reconcile_rollback",
                        rb_code,
                        &deps,
                    )
                    .await
                    {
                        Err(reason) => {
                            rollback_err = Some(reason);
                        }
                        Ok(()) => {
                            let sdir = get_session_dir(thread_id, deps.session_base_dir.as_deref());
                            match run_phase_with_watchdog(
                                build_shell_command(rb_code),
                                1,
                                1,
                                deps.phase_timeout,
                                Some(rb_code),
                                Some(&sdir),
                                false,
                                deps.subprocess_executor.as_ref(),
                            )
                            .await
                            {
                                Ok(res) if res.exit_code == 0 && !res.fatal => {}
                                Ok(res) => {
                                    rollback_err = Some(if !res.stderr.trim().is_empty() {
                                        res.stderr
                                    } else if !res.reason.trim().is_empty() {
                                        res.reason
                                    } else {
                                        format!("Rollback exited with code {}", res.exit_code)
                                    });
                                }
                                Err(e) => {
                                    rollback_err = Some(e.to_string());
                                }
                            }
                        }
                    }
                }
            }
            if let Some(err) = rollback_err {
                self.send_to(
                    SERVER_EVENT_SESSION_END,
                    json!({
                        "summary": format!("Orphaned session {thread_id} rollback failed or was denied: {err}"),
                        "success": false,
                        "error": err
                    }),
                    req_id,
                    None,
                );
                return;
            }
            let _ = self
                .db_manager
                .reconcile_orphaned_session(thread_id, "rollback_completed");
            self.send_to(
                SERVER_EVENT_SESSION_END,
                json!({"summary": format!("Orphaned session {thread_id} reconciled and rolled back."), "success": true}),
                req_id,
                None,
            );
            return;
        }
        let _ = self
            .db_manager
            .reconcile_orphaned_session(thread_id, "archive");
        self.send_to(
            SERVER_EVENT_SESSION_END,
            json!({"summary": format!("Orphaned session {thread_id} archived."), "success": true}),
            req_id,
            None,
        );
    }

    async fn handle_download_offline_assets(
        &self,
        parsed: DownloadOfflineAssetsPayload,
        req_id: Option<String>,
        client_id: u64,
    ) {
        let hw = detect_hardware(None);
        let Ok(manifest_res) = self.offline_manifest_manager.afetch_and_verify().await else {
            self.send_to(
                SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                json!({"ok": false, "error": "Failed to load offline manifest."}),
                req_id,
                Some(client_id),
            );
            return;
        };
        if !manifest_res.verified {
            self.send_to(
                SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                json!({"ok": false, "error": "Offline manifest signature verification failed; refusing to download unverified assets."}),
                req_id,
                Some(client_id),
            );
            return;
        }
        let tier_id = parsed
            .tier_id
            .or(hw.recommended_offline_tier.clone())
            .unwrap_or_else(|| "vram_4gb".to_string());
        let models_dir = match parsed.storage_dir {
            Some(dir) => match validate_offline_path_within_app_data(Path::new(&dir), "storage_dir") {
                Ok(safe) => safe,
                Err(e) => {
                    self.send_to(
                        SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                        json!({"ok": false, "error": e.to_string()}),
                        req_id,
                        Some(client_id),
                    );
                    return;
                }
            },
            None => get_default_models_dir(),
        };
        let _ = self
            .db_manager
            .set_config("offline_models_dir", &models_dir.to_string_lossy());

        let seq_c = Arc::clone(&self.seq_counter);
        let clients_c = Arc::clone(&self.clients);
        let req_c = req_id.clone();
        let progress_cb: ProgressCallback = Arc::new(move |prog| {
            Self::send_envelope_raw(
                &seq_c,
                &clients_c,
                SERVER_EVENT_OFFLINE_DOWNLOAD_PROGRESS,
                prog,
                req_c.clone(),
                Some(client_id),
            );
        });

        match download_offline_assets(
            &manifest_res.manifest,
            &tier_id,
            &hw.preferred_backend,
            &get_default_runtime_dir(),
            &models_dir,
            Some(&get_default_staging_dir()),
            Some(&hw.fallback_backend),
            Some(&progress_cb),
        )
        .await
        {
            Ok(bundle) => {
                let model_path = bundle["model_path"].as_str().unwrap_or("");
                let model_sha = bundle["model_sha256"].as_str().unwrap_or("");
                let _ = self.db_manager.set_config("offline_tier", &tier_id);
                let _ = self.db_manager.set_config("offline_model_path", model_path);
                let _ = self.db_manager.set_config("offline_model_sha256", model_sha);
                let launch = self
                    .start_offline_llama_from_db(Some(model_path), Some(model_sha), None)
                    .await;
                self.send_to(
                    SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                    json!({
                        "ok": launch.ok,
                        "tier_id": tier_id,
                        "model": bundle["model"],
                        "model_path": model_path,
                        "port": launch.port,
                        "error": launch.error
                    }),
                    req_id,
                    Some(client_id),
                );
            }
            Err(e) => {
                self.send_to(
                    SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                    json!({
                        "ok": false,
                        "tier_id": tier_id,
                        "error": e.to_string(),
                        "guidance": manifest_res.guidance
                    }),
                    req_id,
                    Some(client_id),
                );
            }
        }
    }

    async fn handle_upgrade_offline_model(
        &self,
        parsed: UpgradeOfflineModelPayload,
        req_id: Option<String>,
        client_id: u64,
    ) {
        let is_running = self
            .runner
            .lock()
            .await
            .as_ref()
            .map(|r| r.is_running())
            .unwrap_or(false);
        if is_running {
            self.send_to(
                SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                json!({"ok": false, "error": "Cannot swap offline model while a diagnostic session is running."}),
                req_id,
                Some(client_id),
            );
            return;
        }
        let hw = detect_hardware(None);
        let Ok(manifest_res) = self.offline_manifest_manager.afetch_and_verify().await else {
            self.send_to(
                SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                json!({"ok": false, "error": "Failed to load offline manifest."}),
                req_id,
                Some(client_id),
            );
            return;
        };
        if !manifest_res.verified {
            self.send_to(
                SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                json!({"ok": false, "error": "Offline manifest signature verification failed; refusing to upgrade from unverified manifest."}),
                req_id,
                Some(client_id),
            );
            return;
        }
        let tier_id = parsed
            .tier_id
            .or(hw.recommended_offline_tier.clone())
            .unwrap_or_else(|| "vram_4gb".to_string());
        let Some(tier_meta) = self
            .offline_manifest_manager
            .get_tier(&manifest_res.manifest, &tier_id)
        else {
            self.send_to(
                SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                json!({"ok": false, "error": format!("Unknown offline tier: {tier_id}")}),
                req_id,
                Some(client_id),
            );
            return;
        };

        let models_dir = match parsed.storage_dir {
            Some(dir) => match validate_offline_path_within_app_data(Path::new(&dir), "storage_dir") {
                Ok(safe) => safe,
                Err(e) => {
                    self.send_to(
                        SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                        json!({"ok": false, "upgraded": true, "error": e.to_string()}),
                        req_id,
                        Some(client_id),
                    );
                    return;
                }
            },
            None => self
                .db_manager
                .get_config("offline_models_dir", None)
                .ok()
                .flatten()
                .and_then(|d| validate_offline_path_within_app_data(Path::new(&d), "offline_models_dir").ok())
                .unwrap_or_else(get_default_models_dir),
        };
        let staging_dir = get_default_staging_dir();
        let staged_path = staging_dir.join(format!("upgrade_{tier_id}.gguf"));
        let active_path = match self
            .db_manager
            .get_config("offline_model_path", None)
            .ok()
            .flatten()
        {
            Some(p) if !p.trim().is_empty() => {
                match validate_offline_path_within_app_data(Path::new(&p), "offline_model_path") {
                    Ok(safe) => safe,
                    Err(e) => {
                        self.send_to(
                            SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                            json!({"ok": false, "tier_id": tier_id, "upgraded": true, "error": e.to_string()}),
                            req_id,
                            Some(client_id),
                        );
                        return;
                    }
                }
            }
            _ => models_dir.join("active_model.gguf"),
        };
        let expected_sha = tier_meta
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let expected_size = tier_meta
            .get("size_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let urls: Vec<String> = tier_meta
            .get("urls")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let seq_c = Arc::clone(&self.seq_counter);
        let clients_c = Arc::clone(&self.clients);
        let req_c = req_id.clone();
        let progress_cb: ProgressCallback = Arc::new(move |prog| {
            Self::send_envelope_raw(
                &seq_c,
                &clients_c,
                SERVER_EVENT_OFFLINE_DOWNLOAD_PROGRESS,
                prog,
                req_c.clone(),
                Some(client_id),
            );
        });

        match download_and_verify_file(
            &urls,
            &staged_path,
            &expected_sha,
            if expected_size > 0 {
                Some(expected_size)
            } else {
                None
            },
            Some(&staging_dir),
            &format!("upgrade:{tier_id}"),
            Some(&progress_cb),
        )
        .await
        {
            Ok(_) => {
                let size_to_check = if expected_size > 0 {
                    expected_size
                } else {
                    fs::metadata(&staged_path).map(|m| m.len()).unwrap_or(0)
                };
                let smoke_ok = if self.mock_mode {
                    true
                } else {
                    let mut smoke_mgr = LlamaManager::default();
                    let smoke_launch = smoke_mgr
                        .start_with_fallback(
                            &staged_path,
                            &hw.preferred_backend,
                            None,
                            None,
                            None,
                            Some(&expected_sha),
                            2048,
                            None,
                            Duration::from_secs(20),
                        )
                        .await;
                    let ok = if smoke_launch.ok {
                        arun_smoke_test(
                            "builtin_offline",
                            "",
                            "",
                            "",
                            "",
                            smoke_launch.port,
                            15,
                        )
                        .await
                        .ok
                    } else {
                        false
                    };
                    smoke_mgr.stop();
                    ok
                };
                let mut llama = self.llama_manager.lock().await;
                match llama
                    .safe_replace_model(
                        &staged_path,
                        &active_path,
                        &expected_sha,
                        size_to_check,
                        &hw.preferred_backend,
                        None,
                        smoke_ok,
                    )
                    .await
                {
                    Ok(launch) => {
                        if launch.ok {
                            let model_name = tier_meta
                                .get("model")
                                .and_then(|v| v.as_str())
                                .unwrap_or(&tier_id);
                            let _ = self.db_manager.set_config("offline_tier", &tier_id);
                            let _ = self
                                .db_manager
                                .set_config("offline_model_path", &active_path.to_string_lossy());
                            let _ = self
                                .db_manager
                                .set_config("offline_model_sha256", &expected_sha);
                            let _ = self.db_manager.set_config("selected_model", model_name);
                        }
                        drop(llama);
                        if launch.ok && !self.mock_mode {
                            let _ = self.aconfigure_llm_from_db().await;
                        }
                        self.send_to(
                            SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                            json!({
                                "ok": launch.ok,
                                "tier_id": tier_id,
                                "model": tier_meta.get("model").and_then(|v| v.as_str()).unwrap_or(&tier_id),
                                "model_path": active_path.to_string_lossy(),
                                "port": launch.port,
                                "upgraded": true,
                                "error": launch.error
                            }),
                            req_id,
                            Some(client_id),
                        );
                    }
                    Err(e) => {
                        self.send_to(
                            SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                            json!({"ok": false, "tier_id": tier_id, "upgraded": true, "error": e.to_string()}),
                            req_id,
                            Some(client_id),
                        );
                    }
                }
            }
            Err(e) => {
                self.send_to(
                    SERVER_EVENT_OFFLINE_DOWNLOAD_RESULT,
                    json!({"ok": false, "tier_id": tier_id, "upgraded": true, "error": e.to_string()}),
                    req_id,
                    Some(client_id),
                );
            }
        }
    }

    async fn handle_check_offline_model_update(&self, req_id: Option<String>, client_id: u64) {
        let hw = detect_hardware(None);
        let Ok(manifest_res) = self.offline_manifest_manager.afetch_and_verify().await else {
            self.send_to(
                SERVER_EVENT_OFFLINE_MODEL_UPDATE_STATUS,
                json!({"update_available": false, "eligible": false, "message": "Failed to load manifest."}),
                req_id,
                Some(client_id),
            );
            return;
        };
        let Some(rec_tier) = self
            .offline_manifest_manager
            .select_tier_for_hardware(&manifest_res.manifest, &hw)
        else {
            self.send_to(
                SERVER_EVENT_OFFLINE_MODEL_UPDATE_STATUS,
                json!({
                    "update_available": false,
                    "eligible": false,
                    "message": hw.offline_disabled_reason.unwrap_or_else(|| "Built-in offline AI ineligible.".to_string())
                }),
                req_id,
                Some(client_id),
            );
            return;
        };
        let current_sha = self
            .db_manager
            .get_config("offline_model_sha256", None)
            .ok()
            .flatten()
            .unwrap_or_default();
        let current_size = self
            .db_manager
            .get_config("offline_model_path", None)
            .ok()
            .flatten()
            .and_then(|p| fs::metadata(Path::new(&p)).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        let new_size = rec_tier
            .get("size_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let plan = calculate_upgrade_storage(
            new_size,
            current_size,
            DEFAULT_DOWNLOAD_BUFFER_BYTES,
            if hw.disk_free_bytes > 0 {
                Some(hw.disk_free_bytes)
            } else {
                None
            },
        );
        let rec_sha = rec_tier
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let update_available = rec_sha != current_sha;
        let tier_id = rec_tier
            .get("tier_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let model = rec_tier.get("model").and_then(|v| v.as_str()).unwrap_or("");
        self.send_to(
            SERVER_EVENT_OFFLINE_MODEL_UPDATE_STATUS,
            json!({
                "update_available": update_available,
                "eligible": true,
                "tier_id": tier_id,
                "model": model,
                "manifest_verified": manifest_res.verified,
                "storage_plan": plan,
                "message": if update_available {
                    format!("Recommended tier {tier_id} ({model}) available ({}).", plan.net_difference_label)
                } else {
                    "Offline model is up to date.".to_string()
                }
            }),
            req_id,
            Some(client_id),
        );
    }
}
