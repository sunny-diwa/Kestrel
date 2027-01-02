//! Pluggable notification sinks for fired/resolved stats alarms.
//!
//! Includes:
//! - `TracingAlarmSink` — structured log output.
//! - `JsonlFileAlarmSink` — append-only redacted JSON-lines audit log (`alarms.jsonl`).
//! - `WebhookAlarmSink` — optional async HTTP POST webhook (Slack/Discord/ntfy/custom).
//! - `WindowsToastAlarmSink` — optional non-blocking Windows toast alert.
//! - `LinuxNotifyAlarmSink` — optional non-blocking Linux `notify-send` desktop alert.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;

use crate::runner::redact_secrets;

use super::alarms::{AlarmEvent, AlarmSeverity};

/// Trait implemented by every alarm notification destination.
#[async_trait]
pub trait AlarmSink: Send + Sync {
    async fn notify(&self, event: &AlarmEvent);
}

/// Logs alarm events through `tracing`.
pub struct TracingAlarmSink;

#[async_trait]
impl AlarmSink for TracingAlarmSink {
    async fn notify(&self, event: &AlarmEvent) {
        if event.kind == "resolved" {
            tracing::info!("{}", event.message);
        } else {
            match event.severity {
                AlarmSeverity::Critical => tracing::error!("{}", event.message),
                AlarmSeverity::Warning => tracing::warn!("{}", event.message),
                AlarmSeverity::Info => tracing::info!("{}", event.message),
            }
        }
    }
}

/// Appends secret-redacted JSON-lines records to a log file on disk.
pub struct JsonlFileAlarmSink {
    path: PathBuf,
}

impl JsonlFileAlarmSink {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

#[async_trait]
impl AlarmSink for JsonlFileAlarmSink {
    async fn notify(&self, event: &AlarmEvent) {
        let mut redacted_event = event.clone();
        redacted_event.message = redact_secrets(&redacted_event.message, &[]);
        let Ok(raw) = serde_json::to_string(&redacted_event) else {
            return;
        };
        let clean = redact_secrets(&raw, &[]);
        let path = self.path.clone();
        let _ = tokio::task::spawn_blocking(move || {
            const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::metadata(&path).map(|m| m.len() >= MAX_LOG_BYTES).unwrap_or(false) {
                let rotated = path.with_extension("jsonl.1");
                let _ = fs::rename(&path, rotated);
            }
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(mut file) = opts.open(&path) {
                let _ = writeln!(file, "{clean}");
            }
        })
        .await;
    }
}

/// Sends alarm notifications via HTTP POST JSON to a configured webhook endpoint.
pub struct WebhookAlarmSink {
    url: String,
    client: reqwest::Client,
}

impl WebhookAlarmSink {
    pub fn new(url: String, timeout: Duration) -> Self {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("valid WebhookAlarmSink HTTP client");
        Self { url, client }
    }
}

#[async_trait]
impl AlarmSink for WebhookAlarmSink {
    async fn notify(&self, event: &AlarmEvent) {
        if self.url.trim().is_empty() {
            return;
        }
        let allow_loopback =
            std::env::var("KESTREL_ALLOW_LOOPBACK_WEBHOOK").as_deref() == Ok("1");
        let validated =
            match crate::external_llm_manager::validate_outbound_url(&self.url, allow_loopback) {
                Ok(u) => u,
                Err(e) => {
                    tracing::warn!("Refusing insecure stats alarm webhook URL: {e}");
                    return;
                }
            };
        if let Err(e) =
            crate::external_llm_manager::validate_outbound_host_ips(&validated, allow_loopback)
        {
            tracing::warn!("Refusing webhook URL due to resolved IP check: {e}");
            return;
        }
        let safe_msg = redact_secrets(&event.message, &[]);
        let body = json!({
            "source": "kestrel-stats",
            "rule_id": event.rule_id,
            "metric": event.metric,
            "kind": event.kind,
            "severity": event.severity,
            "value": event.value,
            "threshold": event.threshold,
            "unit": event.unit,
            "text": safe_msg,
            "timestamp_unix_ms": event.timestamp_unix_ms,
        });
        if let Err(e) = self.client.post(&validated).json(&body).send().await {
            tracing::warn!(
                "Failed to deliver stats alarm webhook: {}",
                redact_secrets(&e.to_string(), &[])
            );
        }
    }
}

/// Optional native Windows desktop toast notification sink (offloaded to `spawn_blocking`).
pub struct WindowsToastAlarmSink;

#[async_trait]
impl AlarmSink for WindowsToastAlarmSink {
    async fn notify(&self, event: &AlarmEvent) {
        #[cfg(windows)]
        {
            let title = if event.kind == "resolved" {
                "Kestrel Stats — Alarm Resolved".to_string()
            } else {
                format!("Kestrel Stats — {:?} Alarm", event.severity)
            };
            let safe_msg = redact_secrets(&event.message, &[]);
            let body = crate::runner::escape_ps_single_quoted(&safe_msg);
            let safe_title = crate::runner::escape_ps_single_quoted(&title);
            let script = format!(
                "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; \
                 $xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
                 $nodes = $xml.GetElementsByTagName('text'); \
                 $nodes.Item(0).AppendChild($xml.CreateTextNode('{safe_title}')) > $null; \
                 $nodes.Item(1).AppendChild($xml.CreateTextNode('{body}')) > $null; \
                 $toast = [Windows.UI.Notifications.ToastNotification]::new($xml); \
                 [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Kestrel').Show($toast)"
            );
            let _ = tokio::task::spawn_blocking(move || {
                let cmd = crate::runner::build_powershell_command(&script);
                let _ = std::process::Command::new(&cmd[0])
                    .args(&cmd[1..])
                    .env_clear()
                    .envs(crate::runner::build_sanitized_env())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            })
            .await;
        }
        #[cfg(not(windows))]
        {
            let _ = event;
        }
    }
}

/// Optional native Linux desktop notification sink via `notify-send` (argv-only, no shell).
pub struct LinuxNotifyAlarmSink;

#[async_trait]
impl AlarmSink for LinuxNotifyAlarmSink {
    async fn notify(&self, event: &AlarmEvent) {
        #[cfg(target_os = "linux")]
        {
            let title = if event.kind == "resolved" {
                "Kestrel Stats — Alarm Resolved".to_string()
            } else {
                format!("Kestrel Stats — {:?} Alarm", event.severity)
            };
            let urgency = match event.severity {
                AlarmSeverity::Critical if event.kind != "resolved" => "critical",
                AlarmSeverity::Warning if event.kind != "resolved" => "normal",
                _ => "low",
            };
            let body = redact_secrets(&event.message, &[]);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = std::process::Command::new("notify-send")
                    .args(["--app-name=Kestrel", "--urgency", urgency, "--", &title, &body])
                    .env_clear()
                    .envs(crate::runner::build_sanitized_env())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            })
            .await;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = event;
        }
    }
}

/// Return the native desktop notification sink for the current OS, if supported.
pub fn default_desktop_alarm_sink() -> Option<Arc<dyn AlarmSink>> {
    #[cfg(windows)]
    {
        return Some(Arc::new(WindowsToastAlarmSink));
    }
    #[cfg(target_os = "linux")]
    {
        return Some(Arc::new(LinuxNotifyAlarmSink));
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        None
    }
}

/// Fans out alarm events to all configured sinks concurrently.
#[derive(Clone, Default)]
pub struct AlarmDispatcher {
    sinks: Vec<Arc<dyn AlarmSink>>,
}

impl AlarmDispatcher {
    pub fn new() -> Self {
        Self { sinks: Vec::new() }
    }

    pub fn add_sink(&mut self, sink: Arc<dyn AlarmSink>) {
        self.sinks.push(sink);
    }

    pub fn is_empty(&self) -> bool {
        self.sinks.is_empty()
    }

    pub async fn dispatch(&self, events: &[AlarmEvent]) {
        if self.sinks.is_empty() || events.is_empty() {
            return;
        }
        for ev in events {
            let futs = self.sinks.iter().map(|s| s.notify(ev));
            futures_util::future::join_all(futs).await;
        }
    }
}
