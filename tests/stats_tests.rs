use std::time::Duration;

use kestrel::db::DatabaseManager;
use kestrel::stats::{
    default_alarm_rules, AlarmEngine, AlarmOperator, AlarmRule, AlarmSeverity, AlarmState,
    BatteryStats, CpuStats, DiskIoStats, DiskVolumeStats, GpuStats, MemoryStats, MetricKind,
    NetworkTotals, SensorStats, StatsConfig, StatsService, StatsSnapshot,
};
use tempfile::tempdir;

fn sample_snapshot(cpu_pct: f64, mem_pct: f64, battery_pct: Option<u8>, ts_ms: i64) -> StatsSnapshot {
    StatsSnapshot {
        timestamp_unix_ms: ts_ms,
        uptime_secs: 1234,
        cpu: CpuStats {
            total_usage_pct: cpu_pct,
            user_pct: cpu_pct * 0.7,
            kernel_pct: cpu_pct * 0.3,
            idle_pct: (100.0 - cpu_pct).max(0.0),
            logical_cores: 8,
        },
        memory: MemoryStats {
            total_bytes: 16 * 1024 * 1024 * 1024,
            used_bytes: ((16.0 * mem_pct / 100.0) * 1024.0 * 1024.0 * 1024.0) as u64,
            available_bytes: 0,
            usage_pct: mem_pct,
            swap_total_bytes: 4 * 1024 * 1024 * 1024,
            swap_used_bytes: 1 * 1024 * 1024 * 1024,
            swap_usage_pct: 25.0,
        },
        disks: vec![DiskVolumeStats {
            mount: "C:\\".to_string(),
            total_bytes: 500_000,
            used_bytes: 300_000,
            free_bytes: 200_000,
            usage_pct: 60.0,
        }],
        disk_io: DiskIoStats {
            read_bytes_total: 1000,
            write_bytes_total: 2000,
            read_bytes_per_sec: 128.0,
            write_bytes_per_sec: 256.0,
        },
        network: Vec::new(),
        network_total: NetworkTotals {
            rx_bytes_total: 10_000,
            tx_bytes_total: 5_000,
            rx_bytes_per_sec: 512.0,
            tx_bytes_per_sec: 256.0,
        },
        battery: battery_pct.map(|p| BatteryStats {
            percent: p,
            ac_connected: false,
            charging: false,
            seconds_remaining: Some(3600),
        }),
        gpus: vec![GpuStats {
            name: "RTX 4090".to_string(),
            vendor: "NVIDIA".to_string(),
            vram_total_bytes: 24_000,
            vram_used_bytes: Some(12_000),
            vram_usage_pct: Some(50.0),
            shared_memory_bytes: 0,
            is_discrete: true,
        }],
        sensors: SensorStats {
            cpu_temp_c: Some(62.0),
            gpu_temp_c: Some(55.0),
        },
        system_totals: Default::default(),
        top_processes: Vec::new(),
    }
}

#[test]
fn test_every_metric_has_default_alarm_and_extractor() {
    let rules = default_alarm_rules();
    let snap = sample_snapshot(40.0, 50.0, Some(80), 1000);

    for kind in MetricKind::ALL {
        assert!(
            rules.iter().any(|r| r.metric == *kind),
            "Missing default alarm rule for metric {:?}",
            kind
        );
        assert!(
            kind.extract(&snap).is_some(),
            "Failed to extract metric {:?}",
            kind
        );
        assert_eq!(MetricKind::parse(kind.as_str()), Some(*kind));
    }
}

#[test]
fn test_alarm_sustain_cooldown_and_hysteresis_resolve() {
    let rule = AlarmRule {
        id: "cpu_high".to_string(),
        metric: MetricKind::CpuUsagePct,
        operator: AlarmOperator::Above,
        threshold: 80.0,
        hysteresis: 5.0,
        sustain_samples: 3,
        cooldown_secs: 60,
        severity: AlarmSeverity::Critical,
        enabled: true,
        label: "CPU Hot".to_string(),
    };
    let mut engine = AlarmEngine::new(vec![rule]);

    // 1st and 2nd breach -> Pending, no event yet
    assert!(engine.evaluate_at(&sample_snapshot(85.0, 40.0, None, 1_000), 1_000).is_empty());
    assert!(engine.evaluate_at(&sample_snapshot(86.0, 40.0, None, 2_000), 2_000).is_empty());
    assert_eq!(engine.list_statuses()[0].state, AlarmState::Pending);

    // 3rd breach -> Firing!
    let evs = engine.evaluate_at(&sample_snapshot(90.0, 40.0, None, 3_000), 3_000);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].kind, "firing");
    assert_eq!(engine.list_statuses()[0].state, AlarmState::Firing);

    // Still breached inside cooldown -> suppressed
    assert!(engine.evaluate_at(&sample_snapshot(92.0, 40.0, None, 10_000), 10_000).is_empty());

    // After cooldown expires -> re-fires
    let refire = engine.evaluate_at(&sample_snapshot(95.0, 40.0, None, 65_000), 65_000);
    assert_eq!(refire.len(), 1);
    assert_eq!(refire[0].kind, "firing");

    // Dip to 77% is still inside hysteresis band [75, 80) -> remains Firing
    assert!(engine.evaluate_at(&sample_snapshot(77.0, 40.0, None, 70_000), 70_000).is_empty());
    assert_eq!(engine.list_statuses()[0].state, AlarmState::Firing);

    // Drop below 75% -> Resolved!
    let resolved = engine.evaluate_at(&sample_snapshot(70.0, 40.0, None, 75_000), 75_000);
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].kind, "resolved");
    assert_eq!(engine.list_statuses()[0].state, AlarmState::Ok);
}

#[test]
fn test_below_operator_for_low_battery_and_disabled_rule() {
    let mut engine = AlarmEngine::new(vec![
        AlarmRule {
            id: "bat_low".to_string(),
            metric: MetricKind::BatteryPct,
            operator: AlarmOperator::Below,
            threshold: 20.0,
            hysteresis: 5.0,
            sustain_samples: 1,
            cooldown_secs: 60,
            severity: AlarmSeverity::Warning,
            enabled: true,
            label: "Low Battery".to_string(),
        },
        AlarmRule {
            id: "cpu_off".to_string(),
            metric: MetricKind::CpuUsagePct,
            operator: AlarmOperator::Above,
            threshold: 1.0,
            hysteresis: 0.0,
            sustain_samples: 1,
            cooldown_secs: 0,
            severity: AlarmSeverity::Info,
            enabled: false,
            label: "Disabled CPU".to_string(),
        },
    ]);

    let evs = engine.evaluate_at(&sample_snapshot(99.0, 50.0, Some(15), 1_000), 1_000);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].rule_id, "bat_low");
    assert_eq!(evs[0].kind, "firing");

    // 23% is inside hysteresis (<= 25%) so still firing
    assert!(engine.evaluate_at(&sample_snapshot(99.0, 50.0, Some(23), 2_000), 2_000).is_empty());

    // 30% recovers cleanly
    let rec = engine.evaluate_at(&sample_snapshot(99.0, 50.0, Some(30), 3_000), 3_000);
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].kind, "resolved");
}

#[tokio::test]
async fn test_sqlite_alarm_persistence_and_stats_service() {
    let dir = tempdir().unwrap();
    let db = DatabaseManager::new(Some(dir.path().join("stats.db"))).unwrap();

    let cfg = StatsConfig {
        interval: Duration::from_millis(250),
        history_capacity: 5,
        include_processes_on_tick: false,
        process_limit: 5,
    };
    let svc = StatsService::new(cfg, Some(db.clone()));

    // Default rules seeded automatically for every MetricKind
    let statuses = svc.list_alarm_statuses().await;
    assert_eq!(statuses.len(), MetricKind::ALL.len());

    // Custom rule persists across DatabaseManager reads
    let custom = AlarmRule {
        id: "custom_mem".to_string(),
        metric: MetricKind::MemoryUsagePct,
        operator: AlarmOperator::Above,
        threshold: 70.0,
        hysteresis: 2.0,
        sustain_samples: 1,
        cooldown_secs: 30,
        severity: AlarmSeverity::Warning,
        enabled: true,
        label: "Custom RAM".to_string(),
    };
    svc.upsert_alarm_rule(custom).await.unwrap();
    assert!(db
        .list_alarm_rules()
        .unwrap()
        .iter()
        .any(|r| r.id == "custom_mem"));

    // Delete persists
    assert!(svc.delete_alarm_rule("custom_mem").await.unwrap());
    assert!(!db
        .list_alarm_rules()
        .unwrap()
        .iter()
        .any(|r| r.id == "custom_mem"));

    // Record and list alarm events
    let mut eng = AlarmEngine::new(vec![AlarmRule {
        id: "test_evt".to_string(),
        metric: MetricKind::CpuTempC,
        operator: AlarmOperator::Above,
        threshold: 50.0,
        hysteresis: 2.0,
        sustain_samples: 1,
        cooldown_secs: 0,
        severity: AlarmSeverity::Critical,
        enabled: true,
        label: "Test Temp".to_string(),
    }]);
    let fired = eng.evaluate_at(&sample_snapshot(20.0, 20.0, None, 5_000), 5_000);
    db.record_alarm_event(&fired[0]).unwrap();
    let history = svc.list_alarm_events(10);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].rule_id, "test_evt");

    let (snap, _) = svc.snapshot_now(false).await;
    assert!(snap.cpu.logical_cores >= 1);
}
