//! Lightweight native Linux system telemetry collector (`/proc`, `/sys`, and `statvfs`).
//!
//! Reads kernel virtual files directly with zero subprocess spawning and stores delta counters
//! in memory for CPU, disk I/O, and network throughput calculations.
//! Pure parsing helpers are always compiled so unit tests execute on any OS.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use super::metrics::{
    round2, safe_pct, CpuStats, DiskIoStats, MemoryStats, NetworkInterfaceStats, NetworkTotals,
    StatsSnapshot,
};

const SECTOR_SIZE_BYTES: u64 = 512;

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Raw cumulative CPU jiffies parsed from the aggregate `cpu ` line of `/proc/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcCpuCounters {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl ProcCpuCounters {
    pub fn total(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    pub fn idle_total(&self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }

    pub fn user_total(&self) -> u64 {
        self.user.saturating_add(self.nice)
    }

    pub fn kernel_total(&self) -> u64 {
        self.system
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }
}

/// Parse aggregate `cpu ` counters from `/proc/stat`.
pub fn parse_proc_stat(contents: &str) -> Option<ProcCpuCounters> {
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            let nums: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|t| t.parse::<u64>().ok())
                .collect();
            if nums.len() >= 4 {
                return Some(ProcCpuCounters {
                    user: nums[0],
                    nice: nums[1],
                    system: nums[2],
                    idle: nums[3],
                    iowait: nums.get(4).copied().unwrap_or(0),
                    irq: nums.get(5).copied().unwrap_or(0),
                    softirq: nums.get(6).copied().unwrap_or(0),
                    steal: nums.get(7).copied().unwrap_or(0),
                });
            }
        }
    }
    None
}

/// Compute `CpuStats` from two `/proc/stat` counter snapshots.
pub fn compute_cpu_stats(
    prev: Option<ProcCpuCounters>,
    curr: ProcCpuCounters,
    logical_cores: u32,
) -> CpuStats {
    let Some(p) = prev else {
        return CpuStats {
            total_usage_pct: 0.0,
            user_pct: 0.0,
            kernel_pct: 0.0,
            idle_pct: 100.0,
            logical_cores,
        };
    };
    let total_delta = curr.total().saturating_sub(p.total());
    if total_delta == 0 {
        return CpuStats {
            total_usage_pct: 0.0,
            user_pct: 0.0,
            kernel_pct: 0.0,
            idle_pct: 100.0,
            logical_cores,
        };
    }
    let idle_delta = curr.idle_total().saturating_sub(p.idle_total());
    let user_delta = curr.user_total().saturating_sub(p.user_total());
    let kernel_delta = curr.kernel_total().saturating_sub(p.kernel_total());
    let busy_delta = total_delta.saturating_sub(idle_delta);
    let tf = total_delta as f64;
    CpuStats {
        total_usage_pct: round2((busy_delta as f64 / tf * 100.0).clamp(0.0, 100.0)),
        user_pct: round2((user_delta as f64 / tf * 100.0).clamp(0.0, 100.0)),
        kernel_pct: round2((kernel_delta as f64 / tf * 100.0).clamp(0.0, 100.0)),
        idle_pct: round2((idle_delta as f64 / tf * 100.0).clamp(0.0, 100.0)),
        logical_cores,
    }
}

/// Parse `/proc/meminfo` (values reported in KiB) into `MemoryStats`.
pub fn parse_proc_meminfo(contents: &str) -> MemoryStats {
    let mut mem_total = 0u64;
    let mut mem_free = 0u64;
    let mut mem_available: Option<u64> = None;
    let mut buffers = 0u64;
    let mut cached = 0u64;
    let mut swap_total = 0u64;
    let mut swap_free = 0u64;

    for line in contents.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let kb = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let bytes = kb.saturating_mul(1024);
        match key.trim() {
            "MemTotal" => mem_total = bytes,
            "MemFree" => mem_free = bytes,
            "MemAvailable" => mem_available = Some(bytes),
            "Buffers" => buffers = bytes,
            "Cached" => cached = bytes,
            "SwapTotal" => swap_total = bytes,
            "SwapFree" => swap_free = bytes,
            _ => {}
        }
    }

    let available = mem_available
        .unwrap_or_else(|| mem_free.saturating_add(buffers).saturating_add(cached))
        .min(mem_total);
    let used = mem_total.saturating_sub(available);
    let swap_used = swap_total.saturating_sub(swap_free.min(swap_total));

    MemoryStats {
        total_bytes: mem_total,
        used_bytes: used,
        available_bytes: available,
        usage_pct: safe_pct(used, mem_total),
        swap_total_bytes: swap_total,
        swap_used_bytes: swap_used,
        swap_usage_pct: safe_pct(swap_used, swap_total),
    }
}

/// Parse uptime seconds from `/proc/uptime`.
pub fn parse_proc_uptime(contents: &str) -> u64 {
    contents
        .split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .map(|s| s.max(0.0) as u64)
        .unwrap_or(0)
}

/// Parse allocated open file descriptors from `/proc/sys/fs/file-nr`.
pub fn parse_proc_file_nr(contents: &str) -> u32 {
    contents
        .split_whitespace()
        .next()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0)
}

/// Parse total kernel threads (entities) from the 4th field (`runnable/total`) of `/proc/loadavg`.
pub fn parse_proc_loadavg_threads(contents: &str) -> u32 {
    contents
        .split_whitespace()
        .nth(3)
        .and_then(|s| s.split_once('/').map(|(_, total)| total))
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0)
}

/// Return `true` if a Linux block device name in `/proc/diskstats` is a whole physical disk
/// (avoids double-counting partitions like `sda1` / `nvme0n1p1` or virtual `loop0` / `ram0`).
pub fn is_whole_block_device(name: &str) -> bool {
    if name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("sr")
        || name.starts_with("dm-")
        || name.starts_with("md")
        || name.starts_with("zram")
    {
        return false;
    }
    if name.starts_with("nvme") || name.starts_with("mmcblk") {
        // nvme0n1 is whole disk; nvme0n1p1 is a partition.
        return !name
            .rsplit_once('p')
            .map(|(_, tail)| !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false);
    }
    if name.starts_with("sd")
        || name.starts_with("vd")
        || name.starts_with("hd")
        || name.starts_with("xvd")
    {
        // sda is whole disk; sda1 is a partition.
        return !name.ends_with(|c: char| c.is_ascii_digit());
    }
    false
}

/// Parse cumulative `(read_bytes, write_bytes)` across whole physical disks in `/proc/diskstats`.
pub fn parse_proc_diskstats(contents: &str) -> (u64, u64) {
    let mut read_sectors = 0u64;
    let mut write_sectors = 0u64;
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let dev = fields[2];
        if !is_whole_block_device(dev) {
            continue;
        }
        let r = fields[5].parse::<u64>().unwrap_or(0);
        let w = fields[9].parse::<u64>().unwrap_or(0);
        read_sectors = read_sectors.saturating_add(r);
        write_sectors = write_sectors.saturating_add(w);
    }
    (
        read_sectors.saturating_mul(SECTOR_SIZE_BYTES),
        write_sectors.saturating_mul(SECTOR_SIZE_BYTES),
    )
}

/// Compute `DiskIoStats` from current cumulative bytes and previous sample.
pub fn compute_disk_io_stats(
    prev: Option<(u64, u64, f64)>,
    read_total: u64,
    write_total: u64,
    elapsed_secs: f64,
) -> DiskIoStats {
    let (read_bps, write_bps) = if let Some((pr, pw, _)) = prev {
        if elapsed_secs > 0.001 {
            (
                round2(read_total.saturating_sub(pr) as f64 / elapsed_secs),
                round2(write_total.saturating_sub(pw) as f64 / elapsed_secs),
            )
        } else {
            (0.0, 0.0)
        }
    } else {
        (0.0, 0.0)
    };
    DiskIoStats {
        read_bytes_total: read_total,
        write_bytes_total: write_total,
        read_bytes_per_sec: read_bps,
        write_bytes_per_sec: write_bps,
    }
}

/// Parse non-loopback `(iface_name, rx_bytes, tx_bytes)` tuples from `/proc/net/dev`.
pub fn parse_proc_net_dev(contents: &str) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for line in contents.lines().skip(2) {
        let Some((name_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name_raw.trim();
        if name.is_empty() || name == "lo" {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let rx = cols[0].parse::<u64>().unwrap_or(0);
        let tx = cols[8].parse::<u64>().unwrap_or(0);
        out.push((name.to_string(), rx, tx));
    }
    out
}

/// Aggregate per-interface RX/TX rates from `/proc/net/dev` snapshots.
pub fn compute_network_stats(
    rows: Vec<(String, u64, u64, bool, u64)>, // (name, rx, tx, is_up, link_speed_bps)
    prev: &HashMap<String, (u64, u64)>,
    elapsed_secs: Option<f64>,
) -> (Vec<NetworkInterfaceStats>, NetworkTotals) {
    let mut interfaces = Vec::with_capacity(rows.len());
    let mut totals = NetworkTotals::default();

    for (name, rx, tx, is_up, link_speed_bps) in rows {
        let (rx_bps, tx_bps) = match (prev.get(&name), elapsed_secs) {
            (Some(&(prx, ptx)), Some(dt)) if dt > 0.001 => (
                round2(rx.saturating_sub(prx) as f64 / dt),
                round2(tx.saturating_sub(ptx) as f64 / dt),
            ),
            _ => (0.0, 0.0),
        };
        totals.rx_bytes_total = totals.rx_bytes_total.saturating_add(rx);
        totals.tx_bytes_total = totals.tx_bytes_total.saturating_add(tx);
        totals.rx_bytes_per_sec = round2(totals.rx_bytes_per_sec + rx_bps);
        totals.tx_bytes_per_sec = round2(totals.tx_bytes_per_sec + tx_bps);

        interfaces.push(NetworkInterfaceStats {
            name,
            rx_bytes_total: rx,
            tx_bytes_total: tx,
            rx_bytes_per_sec: rx_bps,
            tx_bytes_per_sec: tx_bps,
            link_speed_bps,
            is_up,
        });
    }

    (interfaces, totals)
}

/// Parse real local mount points from `/proc/mounts`, skipping pseudo/virtual filesystems.
pub fn parse_proc_mounts(contents: &str) -> Vec<String> {
    const SKIP_FS: &[&str] = &[
        "proc",
        "sysfs",
        "devtmpfs",
        "devpts",
        "tmpfs",
        "cgroup",
        "cgroup2",
        "pstore",
        "bpf",
        "securityfs",
        "debugfs",
        "tracefs",
        "hugetlbfs",
        "mqueue",
        "fusectl",
        "configfs",
        "autofs",
        "overlay",
        "squashfs",
        "nsfs",
        "binfmt_misc",
        "rpc_pipefs",
        "efivarfs",
    ];
    let mut seen = Vec::new();
    for line in contents.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let dev = cols[0];
        let mount = cols[1].replace("\\040", " ");
        let fstype = cols[2];
        if SKIP_FS.contains(&fstype) {
            continue;
        }
        if !dev.starts_with('/') && fstype != "zfs" {
            continue;
        }
        if !seen.contains(&mount) {
            seen.push(mount);
        }
    }
    seen
}

/// Parse `(rss_bytes, thread_count)` from `/proc/<pid>/status`.
pub fn parse_proc_pid_status(contents: &str) -> (u64, u32) {
    let mut rss_bytes = 0u64;
    let mut threads = 0u32;
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            rss_bytes = kb.saturating_mul(1024);
        } else if let Some(rest) = line.strip_prefix("Threads:") {
            threads = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
        }
    }
    (rss_bytes, threads)
}

#[cfg(target_os = "linux")]
mod platform {
    use std::ffi::CString;
    use std::fs;
    use std::path::Path;
    use std::time::Instant;

    use super::super::metrics::{
        BatteryStats, DiskVolumeStats, GpuStats, ProcessSummary, SensorStats, SystemTotals,
    };
    use super::*;

    fn read_trimmed(path: impl AsRef<Path>) -> Option<String> {
        fs::read_to_string(path).ok().map(|s| s.trim().to_string())
    }

    fn read_u64(path: impl AsRef<Path>) -> Option<u64> {
        read_trimmed(path)?.parse::<u64>().ok()
    }

    fn read_hex_u32(path: impl AsRef<Path>) -> Option<u32> {
        let s = read_trimmed(path)?;
        let stripped = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(&s);
        u32::from_str_radix(stripped, 16).ok()
    }

    fn vendor_name(vendor_id: u32) -> &'static str {
        match vendor_id {
            0x10DE => "NVIDIA",
            0x1002 => "AMD",
            0x8086 => "Intel",
            _ => "Unknown",
        }
    }

    pub fn statvfs_bytes(mount: &str) -> Option<(u64, u64)> {
        let c_path = CString::new(mount).ok()?;
        let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) };
        if rc != 0 {
            return None;
        }
        let frsize = vfs.f_frsize as u64;
        let total = (vfs.f_blocks as u64).saturating_mul(frsize);
        let free = (vfs.f_bavail as u64).saturating_mul(frsize);
        Some((free, total))
    }

    pub struct LinuxPlatformCollector {
        logical_cores: u32,
        last_cpu: Option<ProcCpuCounters>,
        last_disk_io: Option<(u64, u64, Instant)>,
        last_net_ifaces: HashMap<String, (u64, u64)>,
        last_net_ts: Option<Instant>,
    }

    impl LinuxPlatformCollector {
        pub fn new() -> Self {
            let cores = std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(1);
            Self {
                logical_cores: cores,
                last_cpu: None,
                last_disk_io: None,
                last_net_ifaces: HashMap::new(),
                last_net_ts: None,
            }
        }

        fn sample_cpu(&mut self) -> CpuStats {
            let curr = fs::read_to_string("/proc/stat")
                .ok()
                .and_then(|s| parse_proc_stat(&s));
            let Some(curr_c) = curr else {
                return CpuStats {
                    logical_cores: self.logical_cores,
                    idle_pct: 100.0,
                    ..Default::default()
                };
            };
            let stats = compute_cpu_stats(self.last_cpu, curr_c, self.logical_cores);
            self.last_cpu = Some(curr_c);
            stats
        }

        fn sample_memory(&self) -> MemoryStats {
            fs::read_to_string("/proc/meminfo")
                .map(|s| parse_proc_meminfo(&s))
                .unwrap_or_default()
        }

        fn sample_uptime(&self) -> u64 {
            fs::read_to_string("/proc/uptime")
                .map(|s| parse_proc_uptime(&s))
                .unwrap_or(0)
        }

        fn sample_disks(&self) -> Vec<DiskVolumeStats> {
            let Ok(mounts_txt) = fs::read_to_string("/proc/mounts") else {
                return Vec::new();
            };
            let mut mounts = parse_proc_mounts(&mounts_txt);
            if mounts.is_empty() {
                mounts.push("/".to_string());
            }
            let mut out = Vec::new();
            for mount in mounts {
                if let Some((free, total)) = statvfs_bytes(&mount) {
                    if total == 0 {
                        continue;
                    }
                    let used = total.saturating_sub(free);
                    out.push(DiskVolumeStats {
                        mount,
                        total_bytes: total,
                        used_bytes: used,
                        free_bytes: free,
                        usage_pct: safe_pct(used, total),
                    });
                }
            }
            out
        }

        fn sample_disk_io(&mut self) -> DiskIoStats {
            let now = Instant::now();
            let (read_total, write_total) = fs::read_to_string("/proc/diskstats")
                .map(|s| parse_proc_diskstats(&s))
                .unwrap_or((0, 0));
            let elapsed = self
                .last_disk_io
                .map(|(_, _, ts)| now.duration_since(ts).as_secs_f64())
                .unwrap_or(0.0);
            let prev = self.last_disk_io.map(|(r, w, _)| (r, w, elapsed));
            self.last_disk_io = Some((read_total, write_total, now));
            compute_disk_io_stats(prev, read_total, write_total, elapsed)
        }

        fn sample_network(&mut self) -> (Vec<NetworkInterfaceStats>, NetworkTotals) {
            let now = Instant::now();
            let elapsed = self
                .last_net_ts
                .map(|ts| now.duration_since(ts).as_secs_f64());
            let raw = fs::read_to_string("/proc/net/dev")
                .map(|s| parse_proc_net_dev(&s))
                .unwrap_or_default();

            let mut enriched = Vec::with_capacity(raw.len());
            let mut next_map = HashMap::with_capacity(raw.len());
            for (name, rx, tx) in raw {
                let is_up = read_trimmed(format!("/sys/class/net/{name}/operstate"))
                    .map(|s| s == "up")
                    .unwrap_or(true);
                let speed_mbps = read_trimmed(format!("/sys/class/net/{name}/speed"))
                    .and_then(|s| s.parse::<i64>().ok())
                    .filter(|&m| m > 0)
                    .unwrap_or(0) as u64;
                next_map.insert(name.clone(), (rx, tx));
                enriched.push((name, rx, tx, is_up, speed_mbps.saturating_mul(1_000_000)));
            }

            let res = compute_network_stats(enriched, &self.last_net_ifaces, elapsed);
            self.last_net_ifaces = next_map;
            self.last_net_ts = Some(now);
            res
        }

        fn sample_battery(&self) -> Option<BatteryStats> {
            let ps_dir = Path::new("/sys/class/power_supply");
            let entries = fs::read_dir(ps_dir).ok()?;
            let mut ac_connected = false;
            let mut battery: Option<BatteryStats> = None;

            for entry in entries.flatten() {
                let p = entry.path();
                let kind = read_trimmed(p.join("type")).unwrap_or_default();
                if kind.eq_ignore_ascii_case("Mains") {
                    if read_u64(p.join("online")) == Some(1) {
                        ac_connected = true;
                    }
                    continue;
                }
                if kind.eq_ignore_ascii_case("Battery") && battery.is_none() {
                    let capacity = read_u64(p.join("capacity")).unwrap_or(0).min(100) as u8;
                    let status = read_trimmed(p.join("status")).unwrap_or_default();
                    let charging = status.eq_ignore_ascii_case("Charging");
                    let secs_remaining = if !charging && status.eq_ignore_ascii_case("Discharging") {
                        let e_now = read_u64(p.join("energy_now"))
                            .or_else(|| read_u64(p.join("charge_now")));
                        let p_now = read_u64(p.join("power_now"))
                            .or_else(|| read_u64(p.join("current_now")));
                        match (e_now, p_now) {
                            (Some(e), Some(pw)) if pw > 0 => {
                                Some(((e as f64 / pw as f64) * 3600.0) as u32)
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    battery = Some(BatteryStats {
                        percent: capacity,
                        ac_connected,
                        charging,
                        seconds_remaining: secs_remaining,
                    });
                }
            }
            if let Some(ref mut b) = battery {
                if ac_connected {
                    b.ac_connected = true;
                }
            }
            battery
        }

        fn sample_gpus(&self) -> Vec<GpuStats> {
            let drm_dir = Path::new("/sys/class/drm");
            let Ok(entries) = fs::read_dir(drm_dir) else {
                return Vec::new();
            };
            let mut gpus = Vec::new();
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !name.starts_with("card") || name.contains('-') {
                    continue;
                }
                let dev_dir = entry.path().join("device");
                let Some(vendor_id) = read_hex_u32(dev_dir.join("vendor")) else {
                    continue;
                };
                let vendor = vendor_name(vendor_id).to_string();
                let vram_total = read_u64(dev_dir.join("mem_info_vram_total")).unwrap_or(0);
                let vram_used = read_u64(dev_dir.join("mem_info_vram_used"));
                let vram_pct = match (vram_used, vram_total) {
                    (Some(u), t) if t > 0 => Some(safe_pct(u, t)),
                    _ => None,
                };
                let shared = read_u64(dev_dir.join("mem_info_gtt_total")).unwrap_or(0);
                let device_id = read_hex_u32(dev_dir.join("device")).unwrap_or(0);
                let is_discrete = vendor_id == 0x10DE || vram_total >= 1024 * 1024 * 1024;
                gpus.push(GpuStats {
                    name: format!("{vendor} GPU (0x{device_id:04x})"),
                    vendor,
                    vram_total_bytes: vram_total,
                    vram_used_bytes: vram_used,
                    vram_usage_pct: vram_pct,
                    shared_memory_bytes: shared,
                    is_discrete,
                });
            }
            gpus
        }

        fn sample_sensors(&self) -> SensorStats {
            let mut cpu_temp_c: Option<f64> = None;
            let mut gpu_temp_c: Option<f64> = None;

            if let Ok(entries) = fs::read_dir("/sys/class/hwmon") {
                for entry in entries.flatten() {
                    let p = entry.path();
                    let name = read_trimmed(p.join("name"))
                        .unwrap_or_default()
                        .to_lowercase();
                    let is_cpu = matches!(
                        name.as_str(),
                        "coretemp" | "k10temp" | "zenpower" | "cpu_thermal" | "acpitz"
                    );
                    let is_gpu = matches!(name.as_str(), "amdgpu" | "nvidia" | "nouveau" | "i915" | "xe");
                    if !is_cpu && !is_gpu {
                        continue;
                    }
                    if let Ok(files) = fs::read_dir(&p) {
                        for f in files.flatten() {
                            let fname = f.file_name().to_string_lossy().to_string();
                            if fname.starts_with("temp") && fname.ends_with("_input") {
                                if let Some(millic) = read_u64(f.path()) {
                                    let deg = round2(millic as f64 / 1000.0);
                                    if (0.0..=150.0).contains(&deg) {
                                        if is_cpu {
                                            cpu_temp_c = Some(cpu_temp_c.map_or(deg, |c| c.max(deg)));
                                        }
                                        if is_gpu {
                                            gpu_temp_c = Some(gpu_temp_c.map_or(deg, |c| c.max(deg)));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if cpu_temp_c.is_none() {
                if let Ok(zones) = fs::read_dir("/sys/class/thermal") {
                    for entry in zones.flatten() {
                        let p = entry.path();
                        let ztype = read_trimmed(p.join("type"))
                            .unwrap_or_default()
                            .to_lowercase();
                        if ztype.contains("cpu") || ztype.contains("x86_pkg") || ztype.contains("soc")
                        {
                            if let Some(millic) = read_u64(p.join("temp")) {
                                let deg = round2(millic as f64 / 1000.0);
                                if (0.0..=150.0).contains(&deg) {
                                    cpu_temp_c = Some(cpu_temp_c.map_or(deg, |c| c.max(deg)));
                                }
                            }
                        }
                    }
                }
            }

            SensorStats {
                cpu_temp_c,
                gpu_temp_c,
            }
        }

        fn sample_totals_and_processes(
            &self,
            include_processes: bool,
            process_limit: usize,
        ) -> (SystemTotals, Vec<ProcessSummary>) {
            let mut proc_count = 0u32;
            let mut thread_count = fs::read_to_string("/proc/loadavg")
                .map(|s| parse_proc_loadavg_threads(&s))
                .unwrap_or(0);
            let mut per_proc_threads = 0u32;
            let mut procs = Vec::new();
            let handle_count = fs::read_to_string("/proc/sys/fs/file-nr")
                .map(|s| parse_proc_file_nr(&s))
                .unwrap_or(0);

            if let Ok(entries) = fs::read_dir("/proc") {
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().to_string();
                    let Ok(pid) = fname.parse::<u32>() else {
                        continue;
                    };
                    proc_count = proc_count.saturating_add(1);
                    if !include_processes {
                        continue;
                    }
                    let p = entry.path();
                    let (mem_bytes, threads) = fs::read_to_string(p.join("status"))
                        .map(|s| parse_proc_pid_status(&s))
                        .unwrap_or((0, 0));
                    per_proc_threads = per_proc_threads.saturating_add(threads);
                    let name = read_trimmed(p.join("comm")).unwrap_or_else(|| format!("pid-{pid}"));
                    procs.push(ProcessSummary {
                        pid,
                        name,
                        memory_bytes: mem_bytes,
                    });
                }
            }
            if thread_count == 0 {
                thread_count = per_proc_threads;
            }

            if include_processes {
                procs.sort_by(|a, b| b.memory_bytes.cmp(&a.memory_bytes));
                procs.truncate(process_limit);
            }

            (
                SystemTotals {
                    process_count: proc_count,
                    thread_count,
                    handle_count,
                },
                procs,
            )
        }

        pub fn collect(&mut self, include_processes: bool, process_limit: usize) -> StatsSnapshot {
            let cpu = self.sample_cpu();
            let memory = self.sample_memory();
            let uptime_secs = self.sample_uptime();
            let disks = self.sample_disks();
            let disk_io = self.sample_disk_io();
            let (network, network_total) = self.sample_network();
            let battery = self.sample_battery();
            let gpus = self.sample_gpus();
            let sensors = self.sample_sensors();
            let (system_totals, top_processes) =
                self.sample_totals_and_processes(include_processes, process_limit);

            StatsSnapshot {
                timestamp_unix_ms: now_unix_ms(),
                uptime_secs,
                cpu,
                memory,
                disks,
                disk_io,
                network,
                network_total,
                battery,
                gpus,
                sensors,
                system_totals,
                top_processes,
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::super::metrics::{SensorStats, SystemTotals};
    use super::*;

    pub struct LinuxPlatformCollector {
        logical_cores: u32,
    }

    impl LinuxPlatformCollector {
        pub fn new() -> Self {
            Self {
                logical_cores: std::thread::available_parallelism()
                    .map(|n| n.get() as u32)
                    .unwrap_or(1),
            }
        }

        pub fn collect(&mut self, _include_processes: bool, _process_limit: usize) -> StatsSnapshot {
            StatsSnapshot {
                timestamp_unix_ms: now_unix_ms(),
                uptime_secs: 0,
                cpu: CpuStats {
                    logical_cores: self.logical_cores,
                    idle_pct: 100.0,
                    ..Default::default()
                },
                memory: MemoryStats::default(),
                disks: Vec::new(),
                disk_io: DiskIoStats::default(),
                network: Vec::new(),
                network_total: NetworkTotals::default(),
                battery: None,
                gpus: Vec::new(),
                sensors: SensorStats::default(),
                system_totals: SystemTotals::default(),
                top_processes: Vec::new(),
            }
        }
    }
}

/// Native Linux stats collector reading `/proc`, `/sys`, and `statvfs`.
pub struct LinuxStatsCollector {
    inner: platform::LinuxPlatformCollector,
}

impl Default for LinuxStatsCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxStatsCollector {
    pub fn new() -> Self {
        Self {
            inner: platform::LinuxPlatformCollector::new(),
        }
    }

    /// Capture a single lightweight snapshot. Set `include_processes = true` only on demand.
    pub fn collect(&mut self, include_processes: bool, process_limit: usize) -> StatsSnapshot {
        self.inner.collect(include_processes, process_limit)
    }
}
