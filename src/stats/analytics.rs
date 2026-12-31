//! Lightweight rolling per-metric analytics and trend detection.
//!
//! Stores a fixed-size `VecDeque<f64>` per `MetricKind` (default 60 samples ≈ <6 KB total RAM)
//! to compute min, max, avg, p95, delta, and trend direction without extra allocations.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use super::alarms::{AlarmRuleStatus, AlarmState};
use super::metrics::{format_uptime, round2, HostInfo, MetricKind, StatsSnapshot, SystemTotals};

/// Direction of change comparing the latest sample to the older half of the rolling window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricTrend {
    Rising,
    Falling,
    Stable,
}

/// Summary statistics for a single metric over its rolling window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricSummary {
    pub metric: MetricKind,
    pub display_name: String,
    pub unit: String,
    pub sample_count: usize,
    pub latest: f64,
    pub min: f64,
    pub max: f64,
    pub avg: f64,
    pub p95: f64,
    pub delta: f64,
    pub trend: MetricTrend,
}

/// Compact overview payload combining host info, kernel totals, alarms, and rolling summaries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsSummary {
    pub host: HostInfo,
    pub uptime_secs: u64,
    pub uptime_formatted: String,
    pub system_totals: SystemTotals,
    pub firing_alarm_count: usize,
    pub pending_alarm_count: usize,
    pub metrics: Vec<MetricSummary>,
}

/// Maintains bounded rolling sample buffers for every `MetricKind`.
#[derive(Debug)]
pub struct RollingAnalytics {
    capacity: usize,
    windows: HashMap<MetricKind, VecDeque<f64>>,
}

impl RollingAnalytics {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(2);
        let mut windows = HashMap::with_capacity(MetricKind::ALL.len());
        for &kind in MetricKind::ALL {
            windows.insert(kind, VecDeque::with_capacity(cap));
        }
        Self {
            capacity: cap,
            windows,
        }
    }

    /// Record all available metric values from a snapshot.
    pub fn record(&mut self, snapshot: &StatsSnapshot) {
        for &kind in MetricKind::ALL {
            if let Some(val) = kind.extract(snapshot) {
                if val.is_finite() {
                    let buf = self
                        .windows
                        .entry(kind)
                        .or_insert_with(|| VecDeque::with_capacity(self.capacity));
                    if buf.len() >= self.capacity {
                        buf.pop_front();
                    }
                    buf.push_back(val);
                }
            }
        }
    }

    /// Compute summary stats for a single metric if at least one sample exists.
    pub fn metric_summary(&self, kind: MetricKind) -> Option<MetricSummary> {
        let buf = self.windows.get(&kind)?;
        if buf.is_empty() {
            return None;
        }

        let count = buf.len();
        let latest = *buf.back()?;
        let mut min = f64::INFINITY;
        let mut max = f64::NEG_INFINITY;
        let mut sum = 0.0f64;
        let mut sorted: Vec<f64> = Vec::with_capacity(count);
        for &v in buf {
            if v < min {
                min = v;
            }
            if v > max {
                max = v;
            }
            sum += v;
            sorted.push(v);
        }
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let p95_idx = ((count as f64 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(count - 1);
        let p95 = sorted[p95_idx];
        let avg = sum / count as f64;
        let first = *buf.front()?;
        let delta = latest - first;

        // Treat changes within 2% of baseline (or absolute < 0.5) as stable to avoid noise.
        let noise_band = (avg.abs() * 0.02).max(0.5);
        let trend = if count < 2 || delta.abs() <= noise_band {
            MetricTrend::Stable
        } else if delta > 0.0 {
            MetricTrend::Rising
        } else {
            MetricTrend::Falling
        };

        Some(MetricSummary {
            metric: kind,
            display_name: kind.display_name().to_string(),
            unit: kind.unit().to_string(),
            sample_count: count,
            latest: round2(latest),
            min: round2(min),
            max: round2(max),
            avg: round2(avg),
            p95: round2(p95),
            delta: round2(delta),
            trend,
        })
    }

    /// Build a complete `StatsSummary` suitable for IPC or CLI rendering.
    pub fn build_summary(
        &self,
        host: HostInfo,
        latest_snapshot: Option<&StatsSnapshot>,
        alarm_statuses: &[AlarmRuleStatus],
    ) -> StatsSummary {
        let mut metrics = Vec::with_capacity(MetricKind::ALL.len());
        for &kind in MetricKind::ALL {
            if let Some(summary) = self.metric_summary(kind) {
                metrics.push(summary);
            }
        }
        let firing_alarm_count = alarm_statuses
            .iter()
            .filter(|a| a.state == AlarmState::Firing)
            .count();
        let pending_alarm_count = alarm_statuses
            .iter()
            .filter(|a| a.state == AlarmState::Pending)
            .count();
        let (uptime_secs, system_totals) = latest_snapshot
            .map(|s| (s.uptime_secs, s.system_totals.clone()))
            .unwrap_or_default();

        StatsSummary {
            host,
            uptime_secs,
            uptime_formatted: format_uptime(uptime_secs),
            system_totals,
            firing_alarm_count,
            pending_alarm_count,
            metrics,
        }
    }
}
