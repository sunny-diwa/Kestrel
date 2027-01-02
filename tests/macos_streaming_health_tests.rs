//! Tests for pure macOS telemetry parsers, SSE delta streaming parser, and golden health checks.

use std::path::Path;

use kestrel::llm_factory::parse_sse_delta_line;
use kestrel::stats::health_check::run_health_check_once;
use kestrel::stats::macos::{
    parse_boottime_uptime, parse_df_kp, parse_netstat_ibn, parse_pmset_batt, parse_ps_cpu_usage,
    parse_ps_processes, parse_sysctl_swap, parse_vm_stat_memory,
};
use kestrel::stats::MacOsStatsCollector;

#[test]
fn macos_parsers_handle_realistic_outputs() {
    assert_eq!(
        parse_boottime_uptime("{ sec = 1700000000, usec = 1234 } Sun Nov 14 2023", 1700003600),
        Some(3600)
    );

    let vm = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               10000.
Pages active:                             20000.
Pages speculative:                         5000.
Pages wired down:                          5000.
Pages occupied by compressor:              2000.
";
    let swap = "total = 2048.00M  used = 512.00M  free = 1536.00M  (encrypted)";
    let mem = parse_vm_stat_memory(vm, 16 * 1024 * 1024 * 1024, swap);
    assert_eq!(mem.used_bytes, (20000 + 5000 + 2000) * 16384);
    assert!(mem.usage_pct > 0.0 && mem.usage_pct < 100.0);
    assert_eq!(mem.swap_total_bytes, 2048 * 1024 * 1024);
    assert_eq!(mem.swap_used_bytes, 512 * 1024 * 1024);
    assert!((mem.swap_usage_pct - 25.0).abs() < 0.01);

    let (st, su) = parse_sysctl_swap("total = 4.00G  used = 1.00G  free = 3.00G");
    assert_eq!(st, 4 * 1024 * 1024 * 1024);
    assert_eq!(su, 1024 * 1024 * 1024);

    let cpu = parse_ps_cpu_usage("40.0\n20.0\n10.0\n", 8);
    assert!((cpu.total_usage_pct - 8.75).abs() < 0.01);
    assert_eq!(cpu.logical_cores, 8);

    let df = "\
Filesystem   1024-blocks      Used Available Capacity Mounted on
/dev/disk3s1   482797652 241398826 241398826      50% /
devfs                200       200         0     100% /dev
/dev/disk3s6     1048576   1048576         0     100% /System/Volumes/VM
";
    let disks = parse_df_kp(df);
    assert_eq!(disks.len(), 1);
    assert_eq!(disks[0].mount, "/");
    assert!((disks[0].usage_pct - 50.0).abs() < 0.01);

    let net = "\
Name  Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0   16384 <Link#1>                         10000     0    1000000    10000     0    1000000     0
en0   1500  <Link#6>      aa:bb:cc:dd:ee:ff  50000     0    5242880    25000     0    1048576     0
";
    let (ifaces, rx, tx) = parse_netstat_ibn(net);
    assert_eq!(ifaces.len(), 1);
    assert_eq!(ifaces[0].name, "en0");
    assert_eq!(rx, 5242880);
    assert_eq!(tx, 1048576);

    let batt = "\
Now drawing from 'AC Power'
 -InternalBattery-0 (id=12345)\t87%; charging; 0:45 remaining present: true
";
    let b = parse_pmset_batt(batt).expect("battery");
    assert_eq!(b.percent, 87);
    assert!(b.ac_connected);
    assert!(b.charging);

    let ps = "  123 20480 /Applications/Kestrel.app/Contents/MacOS/kestrel\n  456 51200 /usr/sbin/WindowServer\n";
    let (cnt, procs) = parse_ps_processes(ps);
    assert_eq!(cnt, 2);
    assert_eq!(procs[0].name, "WindowServer");
    assert_eq!(procs[1].name, "kestrel");

    let mut collector = MacOsStatsCollector::new();
    let snap = collector.collect(false, 5);
    assert!(snap.cpu.logical_cores >= 1);
}

#[test]
fn sse_delta_line_parser_extracts_text_and_skips_done() {
    assert_eq!(
        parse_sse_delta_line(r#"data: {"choices":[{"delta":{"content":"Hel"}}]}"#).as_deref(),
        Some("Hel")
    );
    assert_eq!(
        parse_sse_delta_line(r#"data: {"choices":[{"delta":{}}]}"#),
        None
    );
    assert_eq!(parse_sse_delta_line("data: [DONE]"), None);
    assert_eq!(parse_sse_delta_line(": keep-alive"), None);
}

#[tokio::test]
async fn scheduled_health_check_passes_golden_suite_and_detects_drift() {
    let golden = Path::new("config/evals.golden.json");
    let ok_res = run_health_check_once(golden, 0.7, None)
        .await
        .expect("health check ok");
    assert!(ok_res.ok, "expected golden suite to pass: {:?}", ok_res.summary.cases);
    assert!(ok_res.alarm.is_none());

    let drift_res = run_health_check_once(golden, 0.99, None)
        .await
        .expect("health check drift");
    assert!(!drift_res.ok);
    let alarm = drift_res.alarm.expect("expected drift alarm");
    assert_eq!(alarm.rule_id, "agent_health_drift");
    assert!(alarm.message.contains("HEALTH DRIFT"));
}
