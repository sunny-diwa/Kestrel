//! Telemetry export (JSON/CSV) and FixAI diagnostic context bridge.

use serde_json::{json, Value};

use super::alarms::{AlarmRuleStatus, AlarmState};
use super::analytics::{MetricTrend, StatsSummary};
use super::metrics::StatsSnapshot;

/// Export a slice of snapshots as pretty JSON.
pub fn export_history_json(samples: &[StatsSnapshot]) -> anyhow::Result<String> {
    Ok(serde_json::to_string_pretty(samples)?)
}

/// Export a slice of snapshots as compact CSV (one row per sample).
pub fn export_history_csv(samples: &[StatsSnapshot]) -> String {
    let mut out = String::from(
        "timestamp_unix_ms,uptime_secs,cpu_pct,mem_pct,swap_pct,disk_max_pct,disk_read_bps,disk_write_bps,net_rx_bps,net_tx_bps,battery_pct,gpu_vram_max_pct,cpu_temp_c,gpu_temp_c,processes,threads,handles\n",
    );

    for s in samples {
        let disk_max = s
            .disks
            .iter()
            .map(|d| d.usage_pct)
            .reduce(f64::max)
            .map(|v| format!("{v:.2}"))
            .unwrap_or_default();
        let bat = s
            .battery
            .as_ref()
            .map(|b| b.percent.to_string())
            .unwrap_or_default();
        let gpu_vram = s
            .gpus
            .iter()
            .filter_map(|g| g.vram_usage_pct)
            .reduce(f64::max)
            .map(|v| format!("{v:.2}"))
            .unwrap_or_default();
        let cpu_t = s
            .sensors
            .cpu_temp_c
            .map(|v| format!("{v:.1}"))
            .unwrap_or_default();
        let gpu_t = s
            .sensors
            .gpu_temp_c
            .map(|v| format!("{v:.1}"))
            .unwrap_or_default();

        out.push_str(&format!(
            "{},{},{:.2},{:.2},{:.2},{},{:.2},{:.2},{:.2},{:.2},{},{},{},{},{},{},{}\n",
            s.timestamp_unix_ms,
            s.uptime_secs,
            s.cpu.total_usage_pct,
            s.memory.usage_pct,
            s.memory.swap_usage_pct,
            disk_max,
            s.disk_io.read_bytes_per_sec,
            s.disk_io.write_bytes_per_sec,
            s.network_total.rx_bytes_per_sec,
            s.network_total.tx_bytes_per_sec,
            bat,
            gpu_vram,
            cpu_t,
            gpu_t,
            s.system_totals.process_count,
            s.system_totals.thread_count,
            s.system_totals.handle_count,
        ));
    }

    out
}

/// Build a compact diagnostic context payload linking live stats/alarms into FixAI's AI nodes.
pub fn build_diagnostic_context(
    summary: &StatsSummary,
    alarm_statuses: &[AlarmRuleStatus],
) -> Value {
    let active_alarms: Vec<Value> = alarm_statuses
        .iter()
        .filter(|a| a.state == AlarmState::Firing || a.state == AlarmState::Pending)
        .map(|a| {
            json!({
                "rule_id": a.rule.id,
                "metric": a.rule.metric,
                "state": a.state,
                "severity": a.rule.severity,
                "last_value": a.last_value,
                "threshold": a.rule.threshold,
                "label": a.rule.label,
            })
        })
        .collect();

    let rising_metrics: Vec<Value> = summary
        .metrics
        .iter()
        .filter(|m| m.trend == MetricTrend::Rising)
        .map(|m| {
            json!({
                "metric": m.metric,
                "latest": m.latest,
                "avg": m.avg,
                "p95": m.p95,
                "delta": m.delta,
                "unit": m.unit,
            })
        })
        .collect();

    let mut fact_lines = vec![format!(
        "Host: {} ({}/{}, {} cores, uptime {})",
        summary.host.hostname,
        summary.host.os_name,
        summary.host.arch,
        summary.host.logical_cores,
        summary.uptime_formatted
    )];
    if summary.system_totals.process_count > 0 {
        fact_lines.push(format!(
            "Kernel Totals: {} processes, {} threads, {} handles",
            summary.system_totals.process_count,
            summary.system_totals.thread_count,
            summary.system_totals.handle_count
        ));
    }
    for a in alarm_statuses.iter().filter(|x| x.state == AlarmState::Firing) {
        fact_lines.push(format!(
            "ACTIVE ALARM [{:?}]: {} ({} {:.2} vs threshold {:.2})",
            a.rule.severity,
            a.rule.display_name_or_label(),
            a.rule.operator.symbol(),
            a.last_value.unwrap_or(0.0),
            a.rule.threshold
        ));
    }

    json!({
        "summary": summary,
        "active_alarms": active_alarms,
        "rising_metrics": rising_metrics,
        "diagnostic_facts": fact_lines,
    })
}
