//! Lightweight background stats polling service with bounded ring buffer and alarm dispatch.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;

use crate::db::DatabaseManager;

use super::alarms::{default_alarm_rules, AlarmEngine, AlarmEvent, AlarmRule, AlarmRuleStatus};
use super::analytics::{RollingAnalytics, StatsSummary};
use super::export::{build_diagnostic_context, export_history_csv, export_history_json};
use super::metrics::{collect_host_info, HostInfo, StatsSnapshot};
use super::notifications::{AlarmDispatcher, AlarmSink};
use super::PlatformStatsCollector;

/// Configuration for the background stats collector.
#[derive(Debug, Clone)]
pub struct StatsConfig {
    /// Sampling interval (default 2s keeps CPU overhead negligible).
    pub interval: Duration,
    /// Fixed ring-buffer length for recent history (default 60 = 2 min at 2s).
    pub history_capacity: usize,
    /// Whether periodic ticks also inspect top processes (false by default for minimal overhead).
    pub include_processes_on_tick: bool,
    /// Max number of processes returned when requested.
    pub process_limit: usize,
}

impl Default for StatsConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(2),
            history_capacity: 60,
            include_processes_on_tick: false,
            process_limit: 10,
        }
    }
}

/// Callback invoked whenever a new snapshot or alarm event is produced.
pub type StatsEventCallback = Arc<
    dyn Fn(StatsSnapshot, Vec<AlarmEvent>) -> BoxFuture<'static, ()> + Send + Sync,
>;

struct StatsInner {
    collector: PlatformStatsCollector,
    engine: AlarmEngine,
    analytics: RollingAnalytics,
    history: VecDeque<StatsSnapshot>,
    latest: Option<StatsSnapshot>,
    history_capacity: usize,
    host_info: HostInfo,
}

/// Shared handle controlling background telemetry sampling and per-metric alarms.
#[derive(Clone)]
pub struct StatsService {
    pub config: StatsConfig,
    pub db_manager: Option<DatabaseManager>,
    inner: Arc<Mutex<StatsInner>>,
    dispatcher: Arc<Mutex<AlarmDispatcher>>,
    stop_notify: Arc<Notify>,
    task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl StatsService {
    pub fn new(config: StatsConfig, db_manager: Option<DatabaseManager>) -> Self {
        let rules = if let Some(ref db) = db_manager {
            let _ = db.seed_default_alarm_rules_if_empty();
            db.list_alarm_rules()
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(default_alarm_rules)
        } else {
            default_alarm_rules()
        };

        let cap = config.history_capacity.max(1);
        let inner = StatsInner {
            collector: PlatformStatsCollector::new(),
            engine: AlarmEngine::new(rules),
            analytics: RollingAnalytics::new(cap),
            history: VecDeque::with_capacity(cap.min(128)),
            latest: None,
            history_capacity: cap,
            host_info: collect_host_info(),
        };

        Self {
            config,
            db_manager,
            inner: Arc::new(Mutex::new(inner)),
            dispatcher: Arc::new(Mutex::new(AlarmDispatcher::new())),
            stop_notify: Arc::new(Notify::new()),
            task: Arc::new(Mutex::new(None)),
        }
    }

    /// Register an alarm notification sink (tracing, JSONL file, webhook, Windows toast).
    pub async fn add_alarm_sink(&self, sink: Arc<dyn AlarmSink>) {
        self.dispatcher.lock().await.add_sink(sink);
    }

    /// Start the background polling task (idempotent).
    pub async fn start(&self, on_event: Option<StatsEventCallback>) {
        let mut handle_guard = self.task.lock().await;
        if handle_guard.is_some() {
            return;
        }

        let inner = Arc::clone(&self.inner);
        let dispatcher = Arc::clone(&self.dispatcher);
        let db = self.db_manager.clone();
        let stop = Arc::clone(&self.stop_notify);
        let interval = self.config.interval.max(Duration::from_millis(250));
        let include_procs = self.config.include_processes_on_tick;
        let proc_limit = self.config.process_limit;

        *handle_guard = Some(tokio::spawn(async move {
            // Prime delta counters once immediately without emitting a 0% CPU spike.
            {
                let mut g = inner.lock().await;
                let snap = g.collector.collect(false, 0);
                g.latest = Some(snap);
            }

            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = stop.notified() => break,
                    _ = ticker.tick() => {
                        let (snapshot, events) = {
                            let mut g = inner.lock().await;
                            let snap = g.collector.collect(include_procs, proc_limit);
                            let evs = g.engine.evaluate(&snap);
                            g.analytics.record(&snap);
                            if g.history.len() >= g.history_capacity {
                                g.history.pop_front();
                            }
                            g.history.push_back(snap.clone());
                            g.latest = Some(snap.clone());
                            (snap, evs)
                        };

                        if let Some(ref db_mgr) = db {
                            let db_c = db_mgr.clone();
                            let evs_c = events.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                for ev in &evs_c {
                                    let _ = db_c.record_alarm_event(ev);
                                }
                            })
                            .await;
                        }

                        if !events.is_empty() {
                            let disp = dispatcher.lock().await.clone();
                            disp.dispatch(&events).await;
                        }

                        if let Some(ref cb) = on_event {
                            cb(snapshot, events).await;
                        }
                    }
                }
            }
        }));
    }

    /// Stop the background polling loop cleanly.
    pub async fn stop(&self) {
        self.stop_notify.notify_waiters();
        if let Some(handle) = self.task.lock().await.take() {
            handle.abort();
        }
    }

    /// Capture an immediate snapshot (optionally including top processes).
    pub async fn snapshot_now(&self, include_processes: bool) -> (StatsSnapshot, Vec<AlarmEvent>) {
        let (snap, events) = {
            let mut g = self.inner.lock().await;
            let s = g
                .collector
                .collect(include_processes, self.config.process_limit);
            let evs = g.engine.evaluate(&s);
            g.analytics.record(&s);
            if g.history.len() >= g.history_capacity {
                g.history.pop_front();
            }
            g.history.push_back(s.clone());
            g.latest = Some(s.clone());
            (s, evs)
        };
        if let Some(ref db) = self.db_manager {
            let db_c = db.clone();
            let evs_c = events.clone();
            let _ = tokio::task::spawn_blocking(move || {
                for ev in &evs_c {
                    let _ = db_c.record_alarm_event(ev);
                }
            })
            .await;
        }
        if !events.is_empty() {
            let disp = self.dispatcher.lock().await.clone();
            disp.dispatch(&events).await;
        }
        (snap, events)
    }

    pub async fn latest_snapshot(&self) -> Option<StatsSnapshot> {
        self.inner.lock().await.latest.clone()
    }

    pub async fn history(&self) -> Vec<StatsSnapshot> {
        self.inner.lock().await.history.iter().cloned().collect()
    }

    pub async fn list_alarm_statuses(&self) -> Vec<AlarmRuleStatus> {
        self.inner.lock().await.engine.list_statuses()
    }

    pub async fn upsert_alarm_rule(&self, rule: AlarmRule) -> anyhow::Result<()> {
        rule.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Some(ref db) = self.db_manager {
            let db_c = db.clone();
            let rule_c = rule.clone();
            tokio::task::spawn_blocking(move || db_c.upsert_alarm_rule(&rule_c)).await??;
        }
        self.inner.lock().await.engine.upsert_rule(rule);
        Ok(())
    }

    pub async fn delete_alarm_rule(&self, rule_id: &str) -> anyhow::Result<bool> {
        if let Some(ref db) = self.db_manager {
            let db_c = db.clone();
            let id_c = rule_id.to_string();
            let _ = tokio::task::spawn_blocking(move || db_c.delete_alarm_rule(&id_c)).await??;
        }
        Ok(self.inner.lock().await.engine.remove_rule(rule_id))
    }

    pub fn list_alarm_events(&self, limit: usize) -> Vec<AlarmEvent> {
        self.db_manager
            .as_ref()
            .and_then(|db| db.list_alarm_events(limit).ok())
            .unwrap_or_default()
    }

    pub async fn set_alarm_enabled(&self, rule_id: &str, enabled: bool) -> anyhow::Result<bool> {
        let updated_rule = {
            let mut g = self.inner.lock().await;
            if let Some(mut rule) = g.engine.get_rule(rule_id).cloned() {
                rule.enabled = enabled;
                g.engine.upsert_rule(rule.clone());
                Some(rule)
            } else {
                None
            }
        };
        if let Some(rule) = updated_rule {
            if let Some(ref db) = self.db_manager {
                db.upsert_alarm_rule(&rule)?;
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub async fn reset_default_alarms(&self) -> anyhow::Result<()> {
        if let Some(ref db) = self.db_manager {
            db.reset_default_alarm_rules()?;
        }
        let mut g = self.inner.lock().await;
        g.engine = AlarmEngine::with_defaults();
        Ok(())
    }

    pub async fn summary(&self) -> StatsSummary {
        let g = self.inner.lock().await;
        let alarms = g.engine.list_statuses();
        g.analytics
            .build_summary(g.host_info.clone(), g.latest.as_ref(), &alarms)
    }

    pub async fn diagnostic_context(&self) -> serde_json::Value {
        let g = self.inner.lock().await;
        let alarms = g.engine.list_statuses();
        let summary = g
            .analytics
            .build_summary(g.host_info.clone(), g.latest.as_ref(), &alarms);
        build_diagnostic_context(&summary, &alarms)
    }

    pub async fn export_history(&self, format: &str) -> anyhow::Result<String> {
        let samples: Vec<StatsSnapshot> = self.inner.lock().await.history.iter().cloned().collect();
        match format.trim().to_lowercase().as_str() {
            "csv" => Ok(export_history_csv(&samples)),
            "json" | "" => export_history_json(&samples),
            other => anyhow::bail!("Unsupported export format '{other}'; expected 'json' or 'csv'."),
        }
    }
}
