use std::fs;
use std::sync::Arc;
use std::time::Duration;

use kestrel::db::DatabaseManager;
use kestrel::stats::{
    build_diagnostic_context, collect_host_info, export_history_csv, export_history_json,
    format_uptime, AlarmDispatcher, AlarmEngine, AlarmEvent, AlarmOperator, AlarmRule,
    AlarmSeverity, CpuStats, JsonlFileAlarmSink, MemoryStats, MetricKind, MetricTrend,
    RollingAnalytics, StatsConfig, StatsService, StatsSnapshot, SystemTotals,
};
use tempfile::tempdir;

fn make_sample(cpu: f64, mem: f64, ts_ms: i64) -> StatsSnapshot {
    StatsSnapshot {
        timestamp_unix_ms: ts_ms,
        uptime_secs: 90_061,
        cpu: CpuStats {
            total_usage_pct: cpu,
            user_pct: cpu * 0.6,
            kernel_pct: cpu * 0.4,
            idle_pct: (100.0 - cpu).max(0.0),
            logical_cores: 8,
        },
        memory: MemoryStats {
            total_bytes: 16 * 1024 * 1024 * 1024,
            used_bytes: ((16.0 * mem / 100.0) * 1024.0 * 1024.0 * 1024.0) as u64,
            available_bytes: 0,
            usage_pct: mem,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            swap_usage_pct: 0.0,
        },
        system_totals: SystemTotals {
            process_count: 142,
            thread_count: 1850,
            handle_count: 42_000,
        },
        ..Default::default()
    }
}

#[test]
fn test_rolling_analytics_min_max_avg_p95_and_trend() {
    let mut analytics = RollingAnalytics::new(5);
    for (i, val) in [10.0, 20.0, 30.0, 40.0, 80.0].iter().enumerate() {
        analytics.record(&make_sample(*val, 50.0, (i as i64) * 1000));
    }

    let cpu = analytics.metric_summary(MetricKind::CpuUsagePct).unwrap();
    assert_eq!(cpu.sample_count, 5);
    assert_eq!(cpu.min, 10.0);
    assert_eq!(cpu.max, 80.0);
    assert_eq!(cpu.avg, 36.0);
    assert_eq!(cpu.p95, 80.0);
    assert_eq!(cpu.delta, 70.0);
    assert_eq!(cpu.trend, MetricTrend::Rising);

    let mem = analytics.metric_summary(MetricKind::MemoryUsagePct).unwrap();
    assert_eq!(mem.trend, MetricTrend::Stable);

    assert_eq!(format_uptime(90_061), "1d 1h 1m");
    assert_eq!(format_uptime(3_720), "1h 2m");
    assert_eq!(format_uptime(125), "2m 5s");
}

#[test]
fn test_export_csv_json_and_diagnostic_context() {
    let samples = vec![make_sample(45.5, 72.25, 1_000), make_sample(88.0, 75.0, 2_000)];
    let csv = export_history_csv(&samples);
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].starts_with("timestamp_unix_ms,uptime_secs,cpu_pct"));
    assert!(lines[1].contains("45.50,72.25"));
    assert!(lines[2].contains(",142,1850,42000"));

    let json_text = export_history_json(&samples).unwrap();
    let parsed: Vec<StatsSnapshot> = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed.len(), 2);

    let mut analytics = RollingAnalytics::new(10);
    for s in &samples {
        analytics.record(s);
    }
    let mut engine = AlarmEngine::new(vec![AlarmRule {
        id: "cpu_crit".to_string(),
        metric: MetricKind::CpuUsagePct,
        operator: AlarmOperator::Above,
        threshold: 80.0,
        hysteresis: 2.0,
        sustain_samples: 1,
        cooldown_secs: 60,
        severity: AlarmSeverity::Critical,
        enabled: true,
        label: "CPU Spike".to_string(),
    }]);
    let _ = engine.evaluate_at(&samples[1], 2_000);
    let statuses = engine.list_statuses();
    let summary = analytics.build_summary(collect_host_info(), Some(&samples[1]), &statuses);
    assert_eq!(summary.firing_alarm_count, 1);

    let ctx = build_diagnostic_context(&summary, &statuses);
    let facts = ctx["diagnostic_facts"].as_array().unwrap();
    assert!(facts.iter().any(|f| f.as_str().unwrap().contains("ACTIVE ALARM")));
    assert!(facts.iter().any(|f| f.as_str().unwrap().contains("142 processes")));
}

#[tokio::test]
async fn test_jsonl_alarm_sink_and_redaction() {
    let dir = tempdir().unwrap();
    let log_path = dir.path().join("alarms.jsonl");

    let mut dispatcher = AlarmDispatcher::new();
    dispatcher.add_sink(Arc::new(JsonlFileAlarmSink::new(log_path.clone())));

    let ev = AlarmEvent {
        rule_id: "r-1".to_string(),
        metric: MetricKind::CpuUsagePct,
        kind: "firing".to_string(),
        severity: AlarmSeverity::Critical,
        value: 95.0,
        threshold: 90.0,
        unit: "%".to_string(),
        message: "ALARM with sk-1234567890abcdef".to_string(),
        timestamp_unix_ms: 1000,
    };
    dispatcher.dispatch(&[ev]).await;

    let content = fs::read_to_string(&log_path).unwrap();
    assert!(!content.contains("sk-1234567890abcdef"));
    assert!(content.contains("[REDACTED]"));
    assert!(content.contains("\"rule_id\":\"r-1\""));
}

#[tokio::test]
async fn test_alarm_toggle_and_reset_defaults() {
    let dir = tempdir().unwrap();
    let db = DatabaseManager::new(Some(dir.path().join("s.db"))).unwrap();
    let svc = StatsService::new(
        StatsConfig {
            interval: Duration::from_secs(1),
            history_capacity: 10,
            include_processes_on_tick: false,
            process_limit: 5,
        },
        Some(db.clone()),
    );

    assert!(svc
        .set_alarm_enabled("default_cpu_usage_pct", false)
        .await
        .unwrap());
    let disabled = svc
        .list_alarm_statuses()
        .await
        .into_iter()
        .find(|s| s.rule.id == "default_cpu_usage_pct")
        .unwrap();
    assert!(!disabled.rule.enabled);

    svc.delete_alarm_rule("default_memory_usage_pct")
        .await
        .unwrap();
    svc.reset_default_alarms().await.unwrap();
    let statuses = svc.list_alarm_statuses().await;
    assert_eq!(statuses.len(), MetricKind::ALL.len());
    let cpu = statuses
        .into_iter()
        .find(|s| s.rule.id == "default_cpu_usage_pct")
        .unwrap();
    assert!(cpu.rule.enabled);
}
