//! Per-metric alarm engine with sustained-sample debouncing, hysteresis, and cooldowns.
//!
//! Every `MetricKind` gets a sensible default rule so alarms work out of the box and can be
//! customized, toggled, or persisted in SQLite (`stats_alarm_rules` / `stats_alarm_events`).

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::metrics::{MetricKind, StatsSnapshot};

/// Comparison operator determining when a metric value violates an alarm rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlarmOperator {
    Above,
    Below,
}

impl AlarmOperator {
    pub fn is_breached(&self, value: f64, threshold: f64) -> bool {
        match self {
            Self::Above => value >= threshold,
            Self::Below => value <= threshold,
        }
    }

    pub fn is_recovered(&self, value: f64, threshold: f64, hysteresis: f64) -> bool {
        let h = hysteresis.max(0.0);
        match self {
            Self::Above => value < (threshold - h),
            Self::Below => value > (threshold + h),
        }
    }

    pub fn symbol(&self) -> &'static str {
        match self {
            Self::Above => ">=",
            Self::Below => "<=",
        }
    }
}

/// Severity classification emitted with alarm events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlarmSeverity {
    Info,
    Warning,
    Critical,
}

/// Lifecycle state of an individual alarm rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AlarmState {
    #[default]
    Ok,
    Pending,
    Firing,
}

/// Configurable threshold rule bound to a single `MetricKind`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlarmRule {
    pub id: String,
    pub metric: MetricKind,
    pub operator: AlarmOperator,
    pub threshold: f64,
    #[serde(default)]
    pub hysteresis: f64,
    #[serde(default = "default_sustain")]
    pub sustain_samples: u32,
    #[serde(default = "default_cooldown")]
    pub cooldown_secs: u64,
    pub severity: AlarmSeverity,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub label: String,
}

impl AlarmRule {
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() {
            return Err("Alarm rule id must not be empty.".to_string());
        }
        if !self.threshold.is_finite() {
            return Err("Alarm threshold must be a finite number.".to_string());
        }
        if !self.hysteresis.is_finite() || self.hysteresis < 0.0 {
            return Err("Alarm hysteresis must be finite and >= 0.".to_string());
        }
        if self.sustain_samples == 0 {
            return Err("Alarm sustain_samples must be >= 1.".to_string());
        }
        if self.cooldown_secs > (i64::MAX / 2000) as u64 {
            return Err("Alarm cooldown_secs exceeds maximum supported range.".to_string());
        }
        if self.metric.unit() == "%" && !(0.0..=100.0).contains(&self.threshold) {
            return Err("Percentage alarm threshold must be within 0..=100.".to_string());
        }
        Ok(())
    }

    pub fn display_name_or_label(&self) -> &str {
        if self.label.trim().is_empty() {
            self.metric.display_name()
        } else {
            self.label.as_str()
        }
    }
}

fn default_sustain() -> u32 {
    3
}

fn default_cooldown() -> u64 {
    60
}

fn default_true() -> bool {
    true
}

/// Event emitted when an alarm fires (or re-fires after cooldown) or resolves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlarmEvent {
    pub rule_id: String,
    pub metric: MetricKind,
    pub kind: String, // "firing" | "resolved"
    pub severity: AlarmSeverity,
    pub value: f64,
    pub threshold: f64,
    pub unit: String,
    pub message: String,
    pub timestamp_unix_ms: i64,
}

/// Per-rule runtime tracking entry.
#[derive(Debug, Clone, Default)]
struct RuleRuntime {
    state: AlarmState,
    breach_streak: u32,
    last_fired_unix_ms: i64,
    last_value: Option<f64>,
}

/// Public snapshot of a rule combined with its live runtime state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlarmRuleStatus {
    #[serde(flatten)]
    pub rule: AlarmRule,
    pub state: AlarmState,
    pub breach_streak: u32,
    pub last_value: Option<f64>,
    pub last_fired_unix_ms: i64,
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Sensible default alarm rule for every single `MetricKind`.
pub fn default_alarm_rules() -> Vec<AlarmRule> {
    const MIB: f64 = 1024.0 * 1024.0;
    vec![
        AlarmRule {
            id: "default_cpu_usage_pct".to_string(),
            metric: MetricKind::CpuUsagePct,
            operator: AlarmOperator::Above,
            threshold: 90.0,
            hysteresis: 5.0,
            sustain_samples: 3,
            cooldown_secs: 60,
            severity: AlarmSeverity::Warning,
            enabled: true,
            label: "High CPU usage".to_string(),
        },
        AlarmRule {
            id: "default_memory_usage_pct".to_string(),
            metric: MetricKind::MemoryUsagePct,
            operator: AlarmOperator::Above,
            threshold: 85.0,
            hysteresis: 5.0,
            sustain_samples: 3,
            cooldown_secs: 60,
            severity: AlarmSeverity::Warning,
            enabled: true,
            label: "High RAM usage".to_string(),
        },
        AlarmRule {
            id: "default_swap_usage_pct".to_string(),
            metric: MetricKind::SwapUsagePct,
            operator: AlarmOperator::Above,
            threshold: 75.0,
            hysteresis: 5.0,
            sustain_samples: 3,
            cooldown_secs: 120,
            severity: AlarmSeverity::Warning,
            enabled: true,
            label: "High swap/pagefile usage".to_string(),
        },
        AlarmRule {
            id: "default_disk_usage_pct".to_string(),
            metric: MetricKind::DiskUsagePct,
            operator: AlarmOperator::Above,
            threshold: 90.0,
            hysteresis: 2.0,
            sustain_samples: 2,
            cooldown_secs: 300,
            severity: AlarmSeverity::Critical,
            enabled: true,
            label: "Low disk space".to_string(),
        },
        AlarmRule {
            id: "default_disk_read_bytes_per_sec".to_string(),
            metric: MetricKind::DiskReadBytesPerSec,
            operator: AlarmOperator::Above,
            threshold: 500.0 * MIB,
            hysteresis: 50.0 * MIB,
            sustain_samples: 3,
            cooldown_secs: 60,
            severity: AlarmSeverity::Info,
            enabled: true,
            label: "Heavy disk read throughput".to_string(),
        },
        AlarmRule {
            id: "default_disk_write_bytes_per_sec".to_string(),
            metric: MetricKind::DiskWriteBytesPerSec,
            operator: AlarmOperator::Above,
            threshold: 500.0 * MIB,
            hysteresis: 50.0 * MIB,
            sustain_samples: 3,
            cooldown_secs: 60,
            severity: AlarmSeverity::Info,
            enabled: true,
            label: "Heavy disk write throughput".to_string(),
        },
        AlarmRule {
            id: "default_network_rx_bytes_per_sec".to_string(),
            metric: MetricKind::NetworkRxBytesPerSec,
            operator: AlarmOperator::Above,
            threshold: 100.0 * MIB,
            hysteresis: 10.0 * MIB,
            sustain_samples: 3,
            cooldown_secs: 60,
            severity: AlarmSeverity::Info,
            enabled: true,
            label: "High download throughput".to_string(),
        },
        AlarmRule {
            id: "default_network_tx_bytes_per_sec".to_string(),
            metric: MetricKind::NetworkTxBytesPerSec,
            operator: AlarmOperator::Above,
            threshold: 100.0 * MIB,
            hysteresis: 10.0 * MIB,
            sustain_samples: 3,
            cooldown_secs: 60,
            severity: AlarmSeverity::Info,
            enabled: true,
            label: "High upload throughput".to_string(),
        },
        AlarmRule {
            id: "default_battery_pct".to_string(),
            metric: MetricKind::BatteryPct,
            operator: AlarmOperator::Below,
            threshold: 20.0,
            hysteresis: 3.0,
            sustain_samples: 2,
            cooldown_secs: 180,
            severity: AlarmSeverity::Warning,
            enabled: true,
            label: "Low battery".to_string(),
        },
        AlarmRule {
            id: "default_gpu_vram_usage_pct".to_string(),
            metric: MetricKind::GpuVramUsagePct,
            operator: AlarmOperator::Above,
            threshold: 90.0,
            hysteresis: 5.0,
            sustain_samples: 3,
            cooldown_secs: 60,
            severity: AlarmSeverity::Warning,
            enabled: true,
            label: "High GPU VRAM usage".to_string(),
        },
        AlarmRule {
            id: "default_cpu_temp_c".to_string(),
            metric: MetricKind::CpuTempC,
            operator: AlarmOperator::Above,
            threshold: 85.0,
            hysteresis: 5.0,
            sustain_samples: 3,
            cooldown_secs: 60,
            severity: AlarmSeverity::Critical,
            enabled: true,
            label: "High CPU temperature".to_string(),
        },
        AlarmRule {
            id: "default_gpu_temp_c".to_string(),
            metric: MetricKind::GpuTempC,
            operator: AlarmOperator::Above,
            threshold: 85.0,
            hysteresis: 5.0,
            sustain_samples: 3,
            cooldown_secs: 60,
            severity: AlarmSeverity::Critical,
            enabled: true,
            label: "High GPU temperature".to_string(),
        },
    ]
}

/// Evaluates `AlarmRule`s against incoming `StatsSnapshot` samples.
#[derive(Debug, Default)]
pub struct AlarmEngine {
    rules: HashMap<String, AlarmRule>,
    runtime: HashMap<String, RuleRuntime>,
}

impl AlarmEngine {
    pub fn new(rules: Vec<AlarmRule>) -> Self {
        let mut map = HashMap::with_capacity(rules.len());
        let mut rt = HashMap::with_capacity(rules.len());
        for rule in rules {
            rt.insert(rule.id.clone(), RuleRuntime::default());
            map.insert(rule.id.clone(), rule);
        }
        Self {
            rules: map,
            runtime: rt,
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(default_alarm_rules())
    }

    pub fn upsert_rule(&mut self, rule: AlarmRule) {
        self.runtime.entry(rule.id.clone()).or_default();
        self.rules.insert(rule.id.clone(), rule);
    }

    pub fn remove_rule(&mut self, rule_id: &str) -> bool {
        self.runtime.remove(rule_id);
        self.rules.remove(rule_id).is_some()
    }

    pub fn get_rule(&self, rule_id: &str) -> Option<&AlarmRule> {
        self.rules.get(rule_id)
    }

    pub fn list_statuses(&self) -> Vec<AlarmRuleStatus> {
        let mut list: Vec<AlarmRuleStatus> = self
            .rules
            .values()
            .map(|rule| {
                let rt = self.runtime.get(&rule.id).cloned().unwrap_or_default();
                AlarmRuleStatus {
                    rule: rule.clone(),
                    state: rt.state,
                    breach_streak: rt.breach_streak,
                    last_value: rt.last_value,
                    last_fired_unix_ms: rt.last_fired_unix_ms,
                }
            })
            .collect();
        list.sort_by(|a, b| a.rule.id.cmp(&b.rule.id));
        list
    }

    /// Evaluate all enabled rules at the current wall-clock timestamp.
    pub fn evaluate(&mut self, snapshot: &StatsSnapshot) -> Vec<AlarmEvent> {
        let ts = if snapshot.timestamp_unix_ms > 0 {
            snapshot.timestamp_unix_ms
        } else {
            now_unix_ms()
        };
        self.evaluate_at(snapshot, ts)
    }

    /// Deterministic evaluation using an explicit timestamp (ideal for unit tests).
    pub fn evaluate_at(&mut self, snapshot: &StatsSnapshot, ts_unix_ms: i64) -> Vec<AlarmEvent> {
        let mut events = Vec::new();
        let mut rule_ids: Vec<String> = self.rules.keys().cloned().collect();
        rule_ids.sort();

        for id in rule_ids {
            let Some(rule) = self.rules.get(&id).cloned() else {
                continue;
            };
            let rt = self.runtime.entry(id.clone()).or_default();

            if !rule.enabled {
                rt.state = AlarmState::Ok;
                rt.breach_streak = 0;
                continue;
            }

            let Some(value) = rule.metric.extract(snapshot) else {
                continue;
            };
            if !value.is_finite() || !rule.threshold.is_finite() {
                continue;
            }
            rt.last_value = Some(value);

            let needed = rule.sustain_samples.max(1);
            let cooldown_ms = i64::try_from(rule.cooldown_secs)
                .unwrap_or(i64::MAX / 2000)
                .saturating_mul(1000);

            if rule.operator.is_breached(value, rule.threshold) {
                rt.breach_streak = rt.breach_streak.saturating_add(1);
                match rt.state {
                    AlarmState::Ok | AlarmState::Pending => {
                        if rt.breach_streak >= needed {
                            rt.state = AlarmState::Firing;
                            rt.last_fired_unix_ms = ts_unix_ms;
                            events.push(build_event(&rule, "firing", value, ts_unix_ms));
                        } else {
                            rt.state = AlarmState::Pending;
                        }
                    }
                    AlarmState::Firing => {
                        if cooldown_ms > 0
                            && ts_unix_ms.saturating_sub(rt.last_fired_unix_ms) >= cooldown_ms
                        {
                            rt.last_fired_unix_ms = ts_unix_ms;
                            events.push(build_event(&rule, "firing", value, ts_unix_ms));
                        }
                    }
                }
            } else if rt.state == AlarmState::Firing {
                if rule
                    .operator
                    .is_recovered(value, rule.threshold, rule.hysteresis)
                {
                    rt.state = AlarmState::Ok;
                    rt.breach_streak = 0;
                    events.push(build_event(&rule, "resolved", value, ts_unix_ms));
                }
            } else {
                rt.state = AlarmState::Ok;
                rt.breach_streak = 0;
            }
        }

        events
    }
}

fn build_event(rule: &AlarmRule, kind: &str, value: f64, ts_unix_ms: i64) -> AlarmEvent {
    let label = if rule.label.trim().is_empty() {
        rule.metric.display_name()
    } else {
        rule.label.as_str()
    };
    let unit = rule.metric.unit();
    let message = if kind == "firing" {
        format!(
            "ALARM [{:?}] {label}: {value:.2}{unit} {} {:.2}{unit}",
            rule.severity,
            rule.operator.symbol(),
            rule.threshold
        )
    } else {
        format!(
            "RESOLVED {label}: {value:.2}{unit} (threshold {} {:.2}{unit})",
            rule.operator.symbol(),
            rule.threshold
        )
    };

    AlarmEvent {
        rule_id: rule.id.clone(),
        metric: rule.metric,
        kind: kind.to_string(),
        severity: rule.severity,
        value,
        threshold: rule.threshold,
        unit: unit.to_string(),
        message,
        timestamp_unix_ms: ts_unix_ms,
    }
}
