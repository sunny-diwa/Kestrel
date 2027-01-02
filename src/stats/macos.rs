//! Lightweight macOS system telemetry collector and pure cross-platform parsers.
//!
//! Uses zero extra crates (`sysctl`, `vm_stat`, `df -kP`, `netstat -ibn`, `pmset -g batt`, `ps`)
//! and keeps all parsing functions pure so unit tests run identically on Linux, Windows, and macOS.

#[cfg(target_os = "macos")]
use std::time::Instant;
use std::time::{SystemTime, UNIX_EPOCH};

use super::metrics::{
    round2, safe_pct, BatteryStats, CpuStats, DiskIoStats, DiskVolumeStats, MemoryStats,
    NetworkInterfaceStats, NetworkTotals, ProcessSummary, SensorStats, StatsSnapshot, SystemTotals,
};

#[cfg(target_os = "macos")]
#[derive(Debug, Default)]
struct PrevNet {
    rx: u64,
    tx: u64,
    at: Option<Instant>,
}

/// Lightweight macOS collector exposing the same API as `WindowsStatsCollector` and `LinuxStatsCollector`.
#[derive(Debug, Default)]
pub struct MacOsStatsCollector {
    #[cfg(target_os = "macos")]
    prev_net: PrevNet,
}

impl MacOsStatsCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn collect(&mut self, include_processes: bool, process_limit: usize) -> StatsSnapshot {
        let timestamp_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let logical_cores = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1);

        #[cfg(target_os = "macos")]
        {
            let uptime_secs = run_cmd("sysctl", &["-n", "kern.boottime"])
                .and_then(|s| parse_boottime_uptime(&s, (timestamp_unix_ms / 1000) as u64))
                .unwrap_or(0);
            let total_mem = run_cmd("sysctl", &["-n", "hw.memsize"])
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let vm = run_cmd("vm_stat", &[]).unwrap_or_default();
            let swap = run_cmd("sysctl", &["-n", "vm.swapusage"]).unwrap_or_default();
            let memory = parse_vm_stat_memory(&vm, total_mem, &swap);

            let top_cpu = run_cmd("ps", &["-Ao", "%cpu="]).unwrap_or_default();
            let cpu = parse_ps_cpu_usage(&top_cpu, logical_cores);

            let df_out = run_cmd("df", &["-kP"]).unwrap_or_default();
            let disks = parse_df_kp(&df_out);

            let net_out = run_cmd("netstat", &["-ibn"]).unwrap_or_default();
            let (mut network, rx_total, tx_total) = parse_netstat_ibn(&net_out);
            let now = Instant::now();
            let dt = self
                .prev_net
                .at
                .map(|t| now.duration_since(t).as_secs_f64())
                .unwrap_or(0.0);
            let (rx_bps, tx_bps) = if dt > 0.05 && rx_total >= self.prev_net.rx && tx_total >= self.prev_net.tx {
                (
                    round2((rx_total - self.prev_net.rx) as f64 / dt),
                    round2((tx_total - self.prev_net.tx) as f64 / dt),
                )
            } else {
                (0.0, 0.0)
            };
            self.prev_net = PrevNet {
                rx: rx_total,
                tx: tx_total,
                at: Some(now),
            };
            if let Some(first) = network.first_mut() {
                first.rx_bytes_per_sec = rx_bps;
                first.tx_bytes_per_sec = tx_bps;
            }

            let battery = run_cmd("pmset", &["-g", "batt"])
                .and_then(|s| parse_pmset_batt(&s));

            let (process_count, top_processes) = if include_processes {
                let ps_out = run_cmd("ps", &["-Ao", "pid=,rss=,comm="]).unwrap_or_default();
                let (cnt, mut procs) = parse_ps_processes(&ps_out);
                procs.truncate(process_limit.clamp(1, 64));
                (cnt, procs)
            } else {
                let cnt = top_cpu.lines().filter(|l| !l.trim().is_empty()).count() as u32;
                (cnt, Vec::new())
            };

            return StatsSnapshot {
                timestamp_unix_ms,
                uptime_secs,
                cpu,
                memory,
                disks,
                disk_io: DiskIoStats::default(),
                network,
                network_total: NetworkTotals {
                    rx_bytes_total: rx_total,
                    tx_bytes_total: tx_total,
                    rx_bytes_per_sec: rx_bps,
                    tx_bytes_per_sec: tx_bps,
                },
                battery,
                gpus: Vec::new(),
                sensors: SensorStats::default(),
                system_totals: SystemTotals {
                    process_count,
                    thread_count: 0,
                    handle_count: 0,
                },
                top_processes,
            };
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (include_processes, process_limit);
            StatsSnapshot {
                timestamp_unix_ms,
                cpu: CpuStats {
                    logical_cores,
                    idle_pct: 100.0,
                    ..Default::default()
                },
                ..Default::default()
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn run_cmd(bin: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(bin).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Parse `sysctl -n kern.boottime` (`{ sec = 1700000000, usec = 0 } ...`) into uptime seconds.
pub fn parse_boottime_uptime(raw: &str, now_secs: u64) -> Option<u64> {
    let idx = raw.find("sec =")?;
    let rest = raw[idx + 5..].trim_start();
    let num: u64 = rest
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    Some(now_secs.saturating_sub(num))
}

/// Parse `vm_stat` output + `hw.memsize` + `vm.swapusage` into `MemoryStats`.
pub fn parse_vm_stat_memory(vm_stat: &str, total_bytes: u64, swap_usage: &str) -> MemoryStats {
    let mut page_size: u64 = 4096;
    if let Some(first) = vm_stat.lines().next() {
        if let Some(idx) = first.find("page size of ") {
            let digits: String = first[idx + 13..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(ps) = digits.parse::<u64>() {
                page_size = ps.max(512);
            }
        }
    }
    let mut active = 0u64;
    let mut wired = 0u64;
    let mut compressed = 0u64;
    let mut free = 0u64;
    for line in vm_stat.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let pages: u64 = v
            .trim()
            .trim_end_matches('.')
            .parse()
            .unwrap_or(0);
        match k.trim() {
            "Pages active" => active = pages,
            "Pages wired down" => wired = pages,
            "Pages occupied by compressor" => compressed = pages,
            "Pages free" | "Pages speculative" => free = free.saturating_add(pages),
            _ => {}
        }
    }
    let used_bytes = active
        .saturating_add(wired)
        .saturating_add(compressed)
        .saturating_mul(page_size)
        .min(total_bytes);
    let available_bytes = if total_bytes > 0 {
        total_bytes.saturating_sub(used_bytes)
    } else {
        free.saturating_mul(page_size)
    };
    let (swap_total_bytes, swap_used_bytes) = parse_sysctl_swap(swap_usage);
    MemoryStats {
        total_bytes,
        used_bytes,
        available_bytes,
        usage_pct: safe_pct(used_bytes, total_bytes),
        swap_total_bytes,
        swap_used_bytes,
        swap_usage_pct: safe_pct(swap_used_bytes, swap_total_bytes),
    }
}

/// Parse `sysctl -n vm.swapusage` (`total = 2048.00M  used = 512.50M  free = ...`) into bytes.
pub fn parse_sysctl_swap(raw: &str) -> (u64, u64) {
    fn extract_mb(text: &str, key: &str) -> u64 {
        let Some(idx) = text.find(key) else {
            return 0;
        };
        let token = text[idx + key.len()..]
            .trim_start()
            .split_whitespace()
            .next()
            .unwrap_or("");
        let (num_str, mult) = if let Some(s) = token.strip_suffix('T') {
            (s, 1024.0 * 1024.0 * 1024.0 * 1024.0)
        } else if let Some(s) = token.strip_suffix('G') {
            (s, 1024.0 * 1024.0 * 1024.0)
        } else if let Some(s) = token.strip_suffix('M') {
            (s, 1024.0 * 1024.0)
        } else if let Some(s) = token.strip_suffix('K') {
            (s, 1024.0)
        } else {
            (token, 1.0)
        };
        num_str
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| (v * mult) as u64)
            .unwrap_or(0)
    }
    (extract_mb(raw, "total ="), extract_mb(raw, "used ="))
}

/// Sum `ps -Ao %cpu=` across all processes, normalized to `[0.0, 100.0]` by core count.
pub fn parse_ps_cpu_usage(raw: &str, logical_cores: u32) -> CpuStats {
    let cores = logical_cores.max(1);
    let sum_pct: f64 = raw
        .lines()
        .filter_map(|l| l.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .sum();
    let total_usage_pct = round2((sum_pct / cores as f64).clamp(0.0, 100.0));
    CpuStats {
        total_usage_pct,
        user_pct: round2(total_usage_pct * 0.75),
        kernel_pct: round2(total_usage_pct * 0.25),
        idle_pct: round2((100.0 - total_usage_pct).max(0.0)),
        logical_cores: cores,
    }
}

/// Parse `df -kP` output into mounted volume stats (filtering pseudo/devfs mounts).
pub fn parse_df_kp(raw: &str) -> Vec<DiskVolumeStats> {
    let mut out = Vec::new();
    for line in raw.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let fs_name = parts[0];
        let mount = parts[5];
        if !fs_name.starts_with('/') || mount.starts_with("/dev") || mount.starts_with("/System/Volumes/VM") {
            continue;
        }
        let total_kb = parts[1].parse::<u64>().unwrap_or(0);
        let used_kb = parts[2].parse::<u64>().unwrap_or(0);
        let avail_kb = parts[3].parse::<u64>().unwrap_or(0);
        if total_kb == 0 {
            continue;
        }
        let total_bytes = total_kb.saturating_mul(1024);
        let used_bytes = used_kb.saturating_mul(1024);
        let free_bytes = avail_kb.saturating_mul(1024);
        out.push(DiskVolumeStats {
            mount: mount.to_string(),
            total_bytes,
            used_bytes,
            free_bytes,
            usage_pct: safe_pct(used_bytes, total_bytes),
        });
    }
    out
}

/// Parse `netstat -ibn` `<Link#>` rows (excluding loopback `lo0`) into interface stats + totals.
pub fn parse_netstat_ibn(raw: &str) -> (Vec<NetworkInterfaceStats>, u64, u64) {
    let mut ifaces = Vec::new();
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 || !cols[2].starts_with("<Link#") {
            continue;
        }
        let name = cols[0];
        if name.starts_with("lo") {
            continue;
        }
        // Standard macOS `netstat -ibn` link row has 11 cols when a MAC Address is present:
        //   Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
        // Interfaces without a link-layer address (utun*, gif*, stf*) omit Address (10 cols):
        //   Name Mtu Network Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
        let has_addr = cols.len() >= 11 || cols[3].contains(':') || cols[3].contains('-');
        let (ib_idx, ob_idx) = if has_addr { (6, 9) } else { (5, 8) };
        let ibytes = cols.get(ib_idx).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        let obytes = cols.get(ob_idx).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        if ibytes == 0 && obytes == 0 {
            continue;
        }
        rx_total = rx_total.saturating_add(ibytes);
        tx_total = tx_total.saturating_add(obytes);
        ifaces.push(NetworkInterfaceStats {
            name: name.to_string(),
            rx_bytes_total: ibytes,
            tx_bytes_total: obytes,
            rx_bytes_per_sec: 0.0,
            tx_bytes_per_sec: 0.0,
            link_speed_bps: 0,
            is_up: true,
        });
    }
    (ifaces, rx_total, tx_total)
}

/// Parse `pmset -g batt` output into optional `BatteryStats`.
pub fn parse_pmset_batt(raw: &str) -> Option<BatteryStats> {
    let ac_connected = raw.contains("AC Power");
    for line in raw.lines() {
        if !line.contains('%') {
            continue;
        }
        let pct_token = line.split_whitespace().find(|t| t.contains('%'))?;
        let digits: String = pct_token.chars().take_while(|c| c.is_ascii_digit()).collect();
        let percent: u8 = digits.parse::<u8>().ok()?.min(100);
        let lower = line.to_lowercase();
        let charging = lower.contains("charging") && !lower.contains("discharging") && !lower.contains("not charging");
        return Some(BatteryStats {
            percent,
            ac_connected,
            charging,
            seconds_remaining: None,
        });
    }
    None
}

/// Parse `ps -Ao pid=,rss=,comm=` output (RSS in KiB) sorted descending by memory.
pub fn parse_ps_processes(raw: &str) -> (u32, Vec<ProcessSummary>) {
    let mut list = Vec::new();
    let mut count = 0u32;
    for line in raw.lines() {
        let mut iter = line.split_whitespace();
        let Some(pid_s) = iter.next() else {
            continue;
        };
        let Some(rss_s) = iter.next() else {
            continue;
        };
        let name = iter.collect::<Vec<_>>().join(" ");
        if let (Ok(pid), Ok(rss_kb)) = (pid_s.parse::<u32>(), rss_s.parse::<u64>()) {
            count = count.saturating_add(1);
            let short_name = name.rsplit('/').next().unwrap_or(&name).to_string();
            list.push(ProcessSummary {
                pid,
                name: short_name,
                memory_bytes: rss_kb.saturating_mul(1024),
            });
        }
    }
    list.sort_by(|a, b| b.memory_bytes.cmp(&a.memory_bytes));
    (count, list)
}
