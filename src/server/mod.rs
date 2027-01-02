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
    SERVER_EVENT_COMMAND_OUTPUT_CHUNK, SERVER_EVENT_LLM_TOKEN,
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
}

mod connection;
mod handlers;
mod runtime;
