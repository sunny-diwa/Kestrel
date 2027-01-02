//! Lightweight native Rust LangSmith tracing client (zero external SDK dependency).
//!
//! Speaks directly to LangSmith's `POST /runs/batch` REST API using the existing pooled
//! `reqwest` (`rustls-tls`) client and a bounded background Tokio batcher.
//!
//! Security & privacy invariants:
//! - **Opt-in only:** Disabled by default. Activated only when `--dev` is passed (matching
//!   the Python version) OR `LANGSMITH_TRACING=true` / `LANGCHAIN_TRACING_V2=true` is set,
//!   AND a LangSmith API key is available in OS Credential Manager (`langsmith`) or env.
//! - **URL/SSRF safety:** Validates `LANGSMITH_ENDPOINT` via `validate_outbound_url(..., true)`
//!   (HTTPS required for non-loopback hosts, link-local/metadata blocked, redirects disabled).
//! - **Secret redaction:** Recursively scrubs API keys, bearer tokens, passwords, and the
//!   configured LangSmith key from all inputs, outputs, metadata, and error strings before
//!   anything enters the outbound queue.
//! - **Non-blocking:** Bounded `mpsc` queue with `try_send` so tracing latency or network
//!   outages never stall diagnostic execution or security gates.
//! - **Subprocess isolation:** `src/runner.rs` strips all `LANGSMITH_*` and `LANGCHAIN_*`
//!   variables before spawning PowerShell or bash commands.

use std::env;
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use serde::Serialize;
use serde_json::{json, Map, Value};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::credentials::get_api_key;
use crate::external_llm_manager::validate_outbound_url;
use crate::runner::redact_secrets;

pub const DEFAULT_LANGSMITH_ENDPOINT: &str = "https://api.smith.langchain.com";
pub const DEFAULT_LANGSMITH_PROJECT: &str = "kestrel";
pub const DEFAULT_BATCH_SIZE: usize = 25;
pub const DEFAULT_FLUSH_INTERVAL_MS: u64 = 2_000;
pub const DEFAULT_QUEUE_CAPACITY: usize = 256;
pub const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 10;

tokio::task_local! {
    static CURRENT_RUN: RunContext;
}

static GLOBAL_TRACER: OnceLock<Mutex<Option<Arc<LangSmithTracer>>>> = OnceLock::new();

fn global_slot() -> &'static Mutex<Option<Arc<LangSmithTracer>>> {
    GLOBAL_TRACER.get_or_init(|| Mutex::new(None))
}

/// LangSmith run category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RunType {
    Chain,
    Llm,
    Tool,
    Prompt,
    Retriever,
    Embedding,
    Parser,
}

impl RunType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Chain => "chain",
            Self::Llm => "llm",
            Self::Tool => "tool",
            Self::Prompt => "prompt",
            Self::Retriever => "retriever",
            Self::Embedding => "embedding",
            Self::Parser => "parser",
        }
    }
}

/// Configuration for the native Rust LangSmith batching tracer.
#[derive(Debug, Clone)]
pub struct LangSmithConfig {
    pub api_key: String,
    pub endpoint: String,
    pub project: String,
    pub tenant_id: Option<String>,
    pub batch_size: usize,
    pub flush_interval: Duration,
    pub queue_capacity: usize,
    pub timeout: Duration,
}

impl LangSmithConfig {
    pub fn new(api_key: impl Into<String>, project: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            endpoint: DEFAULT_LANGSMITH_ENDPOINT.to_string(),
            project: project.into(),
            tenant_id: None,
            batch_size: DEFAULT_BATCH_SIZE,
            flush_interval: Duration::from_millis(DEFAULT_FLUSH_INTERVAL_MS),
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            timeout: Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS),
        }
    }
}

/// Propagated hierarchy identifiers for nested LangSmith runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunContext {
    pub trace_id: Uuid,
    pub run_id: Uuid,
    pub dotted_order: String,
}

/// Result returned by `LangSmithTracer::test_connectivity`.
#[derive(Debug, Clone, Serialize)]
pub struct LangSmithHealthResult {
    pub ok: bool,
    pub endpoint: String,
    pub project: String,
    pub run_id: Option<String>,
    pub error: Option<String>,
}

/// Format a single LangSmith `dotted_order` segment (`YYYYMMDDTHHMMSSffffffZ<uuid>`).
///
/// Crucially contains **no dots** inside the timestamp so `.` strictly separates hierarchy levels.
pub fn format_dotted_order_segment(ts: DateTime<Utc>, id: Uuid) -> String {
    let micros = ts.timestamp_subsec_micros().min(999_999);
    format!("{}{:06}Z{}", ts.format("%Y%m%dT%H%M%S"), micros, id)
}

fn format_iso_utc(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn is_truthy_env(var_name: &str) -> bool {
    match env::var(var_name) {
        Ok(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => false,
    }
}

fn first_nonempty_env(vars: &[&str]) -> Option<String> {
    for name in vars {
        if let Ok(val) = env::var(name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Resolve LangSmith configuration from OS Credential Manager and environment variables.
///
/// Returns `Ok(None)` when tracing is disabled or no API key is configured.
/// Returns `Err(_)` only if tracing is enabled with a key and the configured endpoint is invalid/insecure.
pub fn langsmith_config_from_env(dev_mode: bool) -> Result<Option<LangSmithConfig>> {
    let env_enabled =
        is_truthy_env("LANGSMITH_TRACING") || is_truthy_env("LANGCHAIN_TRACING_V2");
    if !dev_mode && !env_enabled {
        return Ok(None);
    }

    let Some(api_key) = get_api_key("langsmith")
        .or_else(|| first_nonempty_env(&["LANGSMITH_API_KEY", "LANGCHAIN_API_KEY"]))
    else {
        if dev_mode || env_enabled {
            tracing::info!(
                "[LangSmith] Tracing requested but no API key found in Credential Manager or LANGSMITH_API_KEY. Tracing disabled."
            );
        }
        return Ok(None);
    };

    let raw_endpoint = first_nonempty_env(&["LANGSMITH_ENDPOINT", "LANGCHAIN_ENDPOINT"])
        .unwrap_or_else(|| DEFAULT_LANGSMITH_ENDPOINT.to_string());
    let endpoint = validate_outbound_url(&raw_endpoint, true)
        .with_context(|| format!("Invalid LANGSMITH_ENDPOINT '{raw_endpoint}'"))?;

    let project = first_nonempty_env(&["LANGSMITH_PROJECT", "LANGCHAIN_PROJECT"])
        .unwrap_or_else(|| DEFAULT_LANGSMITH_PROJECT.to_string());

    let tenant_id = first_nonempty_env(&["LANGSMITH_TENANT_ID", "LANGCHAIN_TENANT_ID"]);

    let mut cfg = LangSmithConfig::new(api_key, project);
    cfg.endpoint = endpoint;
    cfg.tenant_id = tenant_id;
    Ok(Some(cfg))
}

fn x_api_key_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(x-api-key['":\s=]+)[A-Za-z0-9._/+=-]{4,}"#)
            .expect("valid x-api-key redaction regex")
    })
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "api_key"
            | "apikey"
            | "x-api-key"
            | "x-goog-api-key"
            | "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-tenant-id"
            | "bearer"
            | "password"
            | "passwd"
            | "secret"
            | "private_key"
            | "jwt"
            | "credential"
            | "credentials"
            | "token"
            | "access_token"
            | "refresh_token"
            | "auth_token"
            | "bearer_token"
            | "client_secret"
            | "ipc_secret"
    ) || lower.ends_with("_api_key")
        || lower.ends_with("_secret")
        || lower.ends_with("_password")
        || lower.ends_with("_token")
        || lower.ends_with("_key")
        || lower.ends_with("_auth")
}

/// Redact secrets from an arbitrary string before sending to LangSmith.
pub fn redact_langsmith_text(text: &str, extra_secrets: &[String]) -> String {
    if text.is_empty() {
        return String::new();
    }
    let stage1 = redact_secrets(text, extra_secrets);
    x_api_key_regex()
        .replace_all(&stage1, "${1}[REDACTED]")
        .into_owned()
}

/// Recursively scrub sensitive keys and secret token patterns from a JSON value.
pub fn redact_value(val: &Value, extra_secrets: &[String]) -> Value {
    match val {
        Value::String(s) => Value::String(redact_langsmith_text(s, extra_secrets)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_value(item, extra_secrets))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(k) && !v.is_null() {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                } else {
                    out.insert(k.clone(), redact_value(v, extra_secrets));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

enum TracerCommand {
    Post(Value),
    Patch(Value),
    Flush(oneshot::Sender<Result<()>>),
    Shutdown(oneshot::Sender<()>),
}

struct PendingBatch {
    post: Vec<Value>,
    patch: Vec<Value>,
}

impl PendingBatch {
    fn new() -> Self {
        Self {
            post: Vec::new(),
            patch: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.post.is_empty() && self.patch.is_empty()
    }

    fn len(&self) -> usize {
        self.post.len() + self.patch.len()
    }

    fn take_payload(&mut self) -> Value {
        let post = std::mem::take(&mut self.post);
        let patch = std::mem::take(&mut self.patch);
        json!({
            "post": post,
            "patch": patch,
        })
    }
}

async fn send_batch(
    client: &reqwest::Client,
    batch_url: &str,
    headers: &HeaderMap,
    payload: &Value,
    secret_for_redaction: &str,
) -> Result<()> {
    let resp = client
        .post(batch_url)
        .headers(headers.clone())
        .json(payload)
        .send()
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "LangSmith POST /runs/batch request failed: {}",
                redact_langsmith_text(&e.to_string(), &[secret_for_redaction.to_string()])
            )
        })?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        let preview: String = body.chars().take(240).collect();
        bail!(
            "LangSmith POST /runs/batch returned HTTP {}: {}",
            status,
            redact_langsmith_text(&preview, &[secret_for_redaction.to_string()])
        );
    }
    Ok(())
}

/// Async batching client that posts LangSmith runs to `{endpoint}/runs/batch` and feedback to `{endpoint}/feedback`.
pub struct LangSmithTracer {
    pub endpoint: String,
    pub project: String,
    api_key_redaction: Vec<String>,
    http_client: reqwest::Client,
    auth_headers: HeaderMap,
    feedback_url: String,
    tx: mpsc::Sender<TracerCommand>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl LangSmithTracer {
    /// Construct and spawn the background batch worker (must be called inside a Tokio runtime).
    pub fn new(config: LangSmithConfig) -> Result<Self> {
        let validated_endpoint = validate_outbound_url(&config.endpoint, true)?;
        let api_key = config.api_key.trim().to_string();
        if api_key.is_empty() {
            bail!("LangSmith API key must not be empty.");
        }
        let project = if config.project.trim().is_empty() {
            DEFAULT_LANGSMITH_PROJECT.to_string()
        } else {
            config.project.trim().to_string()
        };

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let key_header = HeaderValue::from_str(&api_key)
            .context("LangSmith API key contains invalid HTTP header characters")?;
        headers.insert("x-api-key", key_header);
        if let Some(ref tid) = config.tenant_id {
            let trimmed = tid.trim();
            if !trimmed.is_empty() {
                let tid_header = HeaderValue::from_str(trimmed)
                    .context("LANGSMITH_TENANT_ID contains invalid HTTP header characters")?;
                headers.insert("x-tenant-id", tid_header);
            }
        }

        let https_only = validated_endpoint.starts_with("https://");
        let client = reqwest::Client::builder()
            .timeout(config.timeout)
            .https_only(https_only)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("Failed to construct LangSmith HTTP client")?;

        let batch_url = format!("{validated_endpoint}/runs/batch");
        let feedback_url = format!("{validated_endpoint}/feedback");
        let client_for_feedback = client.clone();
        let headers_for_feedback = headers.clone();
        let batch_size = config.batch_size.max(1);
        let flush_interval = config.flush_interval.max(Duration::from_millis(50));
        let queue_capacity = config.queue_capacity.max(1);
        let (tx, mut rx) = mpsc::channel::<TracerCommand>(queue_capacity);
        let api_key_for_worker = api_key.clone();

        let worker = tokio::spawn(async move {
            let mut pending = PendingBatch::new();
            let mut ticker = tokio::time::interval(flush_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip the immediate first tick so startup doesn't spin unnecessarily.
            ticker.tick().await;

            loop {
                tokio::select! {
                    cmd_opt = rx.recv() => {
                        match cmd_opt {
                            Some(TracerCommand::Post(item)) => {
                                pending.post.push(item);
                                if pending.len() >= batch_size {
                                    let payload = pending.take_payload();
                                    if let Err(e) = send_batch(&client, &batch_url, &headers, &payload, &api_key_for_worker).await {
                                        tracing::warn!("{e}");
                                    }
                                }
                            }
                            Some(TracerCommand::Patch(item)) => {
                                pending.patch.push(item);
                                if pending.len() >= batch_size {
                                    let payload = pending.take_payload();
                                    if let Err(e) = send_batch(&client, &batch_url, &headers, &payload, &api_key_for_worker).await {
                                        tracing::warn!("{e}");
                                    }
                                }
                            }
                            Some(TracerCommand::Flush(reply)) => {
                                let res = if pending.is_empty() {
                                    Ok(())
                                } else {
                                    let payload = pending.take_payload();
                                    send_batch(&client, &batch_url, &headers, &payload, &api_key_for_worker).await
                                };
                                let _ = reply.send(res);
                            }
                            Some(TracerCommand::Shutdown(reply)) => {
                                if !pending.is_empty() {
                                    let payload = pending.take_payload();
                                    if let Err(e) = send_batch(&client, &batch_url, &headers, &payload, &api_key_for_worker).await {
                                        tracing::warn!("{e}");
                                    }
                                }
                                let _ = reply.send(());
                                break;
                            }
                            None => {
                                if !pending.is_empty() {
                                    let payload = pending.take_payload();
                                    let _ = send_batch(&client, &batch_url, &headers, &payload, &api_key_for_worker).await;
                                }
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !pending.is_empty() {
                            let payload = pending.take_payload();
                            if let Err(e) = send_batch(&client, &batch_url, &headers, &payload, &api_key_for_worker).await {
                                tracing::warn!("{e}");
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            endpoint: validated_endpoint,
            project,
            api_key_redaction: vec![api_key],
            http_client: client_for_feedback,
            auth_headers: headers_for_feedback,
            feedback_url,
            tx,
            worker: Mutex::new(Some(worker)),
        })
    }

    fn enqueue_post(&self, item: Value) {
        if self.tx.try_send(TracerCommand::Post(item)).is_err() {
            tracing::debug!("[LangSmith] Dropping run post event (queue full or closed).");
        }
    }

    fn enqueue_patch(&self, item: Value) {
        if self.tx.try_send(TracerCommand::Patch(item)).is_err() {
            tracing::debug!("[LangSmith] Dropping run patch event (queue full or closed).");
        }
    }

    /// Start a run attached to an explicit parent context (or as a new root run if `parent` is `None`).
    pub fn start_run(
        self: &Arc<Self>,
        name: &str,
        run_type: RunType,
        inputs: Value,
        parent: Option<&RunContext>,
        tags: Vec<String>,
        metadata: Value,
    ) -> RunHandle {
        let now = Utc::now();
        let run_id = Uuid::new_v4();
        let seg = format_dotted_order_segment(now, run_id);
        let (trace_id, parent_run_id, dotted_order) = match parent {
            Some(p) => (
                p.trace_id,
                Some(p.run_id),
                format!("{}.{}", p.dotted_order, seg),
            ),
            None => (run_id, None, seg),
        };
        let ctx = RunContext {
            trace_id,
            run_id,
            dotted_order: dotted_order.clone(),
        };

        let safe_inputs = redact_value(&inputs, &self.api_key_redaction);
        let safe_metadata = redact_value(&metadata, &self.api_key_redaction);

        let mut payload = json!({
            "id": run_id.to_string(),
            "trace_id": trace_id.to_string(),
            "dotted_order": dotted_order,
            "name": name,
            "run_type": run_type.as_str(),
            "session_name": self.project,
            "start_time": format_iso_utc(now),
            "inputs": safe_inputs,
            "extra": {
                "metadata": safe_metadata,
                "runtime": {
                    "library": "kestrel-rust",
                    "platform": std::env::consts::OS,
                    "arch": std::env::consts::ARCH,
                }
            }
        });
        if let Some(pid) = parent_run_id {
            payload["parent_run_id"] = json!(pid.to_string());
        }
        if !tags.is_empty() {
            payload["tags"] = json!(tags);
        }

        self.enqueue_post(payload);

        RunHandle {
            tracer: Arc::clone(self),
            ctx,
            finished: false,
        }
    }

    /// Start a child run automatically nested under the active task-local `RunContext` (if any).
    pub fn start_child(
        self: &Arc<Self>,
        name: &str,
        run_type: RunType,
        inputs: Value,
        tags: Vec<String>,
        metadata: Value,
    ) -> RunHandle {
        let parent = current_run_context();
        self.start_run(name, run_type, inputs, parent.as_ref(), tags, metadata)
    }

    /// Flush all queued run events immediately and report any HTTP error.
    pub async fn flush(&self) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(TracerCommand::Flush(reply_tx))
            .await
            .map_err(|_| anyhow::anyhow!("LangSmith worker is already stopped."))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("LangSmith flush response channel closed."))?
    }

    /// Post an evaluator score (`0.0..=1.0`) to LangSmith's `POST /feedback` API for a given run.
    pub async fn post_feedback(
        &self,
        run_id: Uuid,
        key: &str,
        score: f64,
        comment: &str,
    ) -> Result<()> {
        let clamped = if score.is_finite() {
            score.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let safe_comment = redact_langsmith_text(comment, &self.api_key_redaction);
        let payload = json!({
            "run_id": run_id.to_string(),
            "key": key,
            "score": clamped,
            "comment": safe_comment,
        });
        let resp = self
            .http_client
            .post(&self.feedback_url)
            .headers(self.auth_headers.clone())
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "LangSmith POST /feedback request failed: {}",
                    redact_langsmith_text(&e.to_string(), &self.api_key_redaction)
                )
            })?;
        let status = resp.status();
        if !status.is_success() {
            use futures_util::StreamExt;
            let mut buf = Vec::new();
            let mut stream = resp.bytes_stream();
            while let Some(Ok(chunk)) = stream.next().await {
                let take = (4096usize).saturating_sub(buf.len()).min(chunk.len());
                buf.extend_from_slice(&chunk[..take]);
                if buf.len() >= 4096 {
                    break;
                }
            }
            let preview: String = String::from_utf8_lossy(&buf).chars().take(240).collect();
            bail!(
                "LangSmith POST /feedback returned HTTP {}: {}",
                status,
                redact_langsmith_text(&preview, &self.api_key_redaction)
            );
        }
        Ok(())
    }

    /// Flush pending events and gracefully stop the background worker task.
    pub async fn shutdown(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if matches!(
            tokio::time::timeout(
                Duration::from_secs(3),
                self.tx.send(TracerCommand::Shutdown(reply_tx))
            )
            .await,
            Ok(Ok(()))
        ) {
            let _ = tokio::time::timeout(Duration::from_secs(12), reply_rx).await;
        }
        let handle = self.worker.lock().ok().and_then(|mut g| g.take());
        if let Some(h) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
    }

    /// Emit and flush a minimal synthetic run to verify API key, project, and endpoint connectivity.
    pub async fn test_connectivity(self: &Arc<Self>) -> LangSmithHealthResult {
        let run = self.start_run(
            "kestrel.langsmith_test",
            RunType::Chain,
            json!({"check": "connectivity"}),
            None,
            vec!["kestrel".to_string(), "smoke-test".to_string()],
            json!({"source": "cli"}),
        );
        let run_id = run.context().run_id.to_string();
        run.finish_ok(json!({"status": "ok"}), None);

        match self.flush().await {
            Ok(()) => LangSmithHealthResult {
                ok: true,
                endpoint: self.endpoint.clone(),
                project: self.project.clone(),
                run_id: Some(run_id),
                error: None,
            },
            Err(e) => LangSmithHealthResult {
                ok: false,
                endpoint: self.endpoint.clone(),
                project: self.project.clone(),
                run_id: Some(run_id),
                error: Some(redact_langsmith_text(&e.to_string(), &self.api_key_redaction)),
            },
        }
    }
}

/// Scoped handle for a single LangSmith run. Emits an error patch automatically if dropped early.
pub struct RunHandle {
    tracer: Arc<LangSmithTracer>,
    ctx: RunContext,
    finished: bool,
}

impl RunHandle {
    pub fn context(&self) -> RunContext {
        self.ctx.clone()
    }

    /// Mark the run as successfully completed with redacted outputs and optional extra metadata/usage.
    pub fn finish_ok(mut self, outputs: Value, extra: Option<Value>) {
        self.finished = true;
        let now = Utc::now();
        let mut patch = json!({
            "id": self.ctx.run_id.to_string(),
            "trace_id": self.ctx.trace_id.to_string(),
            "dotted_order": self.ctx.dotted_order,
            "end_time": format_iso_utc(now),
            "outputs": redact_value(&outputs, &self.tracer.api_key_redaction),
        });
        if let Some(ex) = extra {
            patch["extra"] = redact_value(&ex, &self.tracer.api_key_redaction);
        }
        self.tracer.enqueue_patch(patch);
    }

    /// Mark the run as failed with a redacted error message and optional extra metadata.
    pub fn finish_err(mut self, error: &str, extra: Option<Value>) {
        self.finished = true;
        let now = Utc::now();
        let mut patch = json!({
            "id": self.ctx.run_id.to_string(),
            "trace_id": self.ctx.trace_id.to_string(),
            "dotted_order": self.ctx.dotted_order,
            "end_time": format_iso_utc(now),
            "error": redact_langsmith_text(error, &self.tracer.api_key_redaction),
        });
        if let Some(ex) = extra {
            patch["extra"] = redact_value(&ex, &self.tracer.api_key_redaction);
        }
        self.tracer.enqueue_patch(patch);
    }
}

impl Drop for RunHandle {
    fn drop(&mut self) {
        if !self.finished {
            let now = Utc::now();
            let patch = json!({
                "id": self.ctx.run_id.to_string(),
                "trace_id": self.ctx.trace_id.to_string(),
                "dotted_order": self.ctx.dotted_order,
                "end_time": format_iso_utc(now),
                "error": "Run cancelled or dropped before completion.",
            });
            self.tracer.enqueue_patch(patch);
        }
    }
}

/// Return the currently active task-local LangSmith `RunContext`, if any.
pub fn current_run_context() -> Option<RunContext> {
    CURRENT_RUN.try_with(|c| c.clone()).ok()
}

/// Execute an async future inside the given LangSmith `RunContext`.
pub async fn with_run_context<F: Future>(ctx: RunContext, fut: F) -> F::Output {
    CURRENT_RUN.scope(ctx, fut).await
}

/// Install or clear the process-wide LangSmith tracer.
pub fn set_global_tracer(tracer: Option<Arc<LangSmithTracer>>) {
    if let Ok(mut guard) = global_slot().lock() {
        *guard = tracer;
    }
}

/// Retrieve the active process-wide LangSmith tracer, if enabled.
pub fn global_tracer() -> Option<Arc<LangSmithTracer>> {
    global_slot().lock().ok().and_then(|g| g.clone())
}

/// Start a child run on the global tracer (returns `None` with zero overhead when disabled).
pub fn start_global_run(
    name: &str,
    run_type: RunType,
    inputs: Value,
    parent: Option<&RunContext>,
    tags: Vec<String>,
    metadata: Value,
) -> Option<RunHandle> {
    let tracer = global_tracer()?;
    let resolved_parent = parent.cloned().or_else(current_run_context);
    Some(tracer.start_run(
        name,
        run_type,
        inputs,
        resolved_parent.as_ref(),
        tags,
        metadata,
    ))
}

/// Initialize the global LangSmith tracer from environment variables / Credential Manager.
///
/// Returns `true` if tracing was activated, `false` otherwise.
pub fn init_langsmith_from_env(dev_mode: bool) -> bool {
    let cfg = match langsmith_config_from_env(dev_mode) {
        Ok(Some(c)) => c,
        Ok(None) => return false,
        Err(e) => {
            tracing::warn!("[LangSmith] Disabled due to invalid configuration: {e}");
            return false;
        }
    };
    let endpoint = cfg.endpoint.clone();
    let project = cfg.project.clone();
    match LangSmithTracer::new(cfg) {
        Ok(tracer) => {
            set_global_tracer(Some(Arc::new(tracer)));
            tracing::info!("[LangSmith] Tracing active (project={project}, endpoint={endpoint}).");
            true
        }
        Err(e) => {
            tracing::warn!("[LangSmith] Failed to initialize tracer: {e}");
            false
        }
    }
}

/// Flush the global tracer if active.
pub async fn flush_global_tracer() {
    if let Some(tracer) = global_tracer() {
        if let Err(e) = tracer.flush().await {
            tracing::warn!("[LangSmith] Flush failed: {e}");
        }
    }
}

/// Flush and shut down the global tracer if active.
pub async fn shutdown_global_tracer() {
    let tracer = global_slot().lock().ok().and_then(|mut g| g.take());
    if let Some(t) = tracer {
        t.shutdown().await;
    }
}

/// Best-effort upload of an evaluator feedback score onto the global LangSmith tracer.
pub async fn post_global_feedback(run_id: Uuid, key: &str, score: f64, comment: &str) {
    if let Some(tracer) = global_tracer() {
        if let Err(e) = tracer.post_feedback(run_id, key, score, comment).await {
            tracing::warn!("[LangSmith] Feedback upload failed for '{key}': {e}");
        }
    }
}
