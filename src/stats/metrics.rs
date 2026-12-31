//! Typed Windows system stats metrics (modeled after `exelban/stats` for macOS).
//!
//! Designed for minimal heap allocation and direct JSON serialization over WebSocket IPC.

use serde::{Deserialize, Serialize};

/// Canonical identifier for every alarmable system metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    CpuUsagePct,
    MemoryUsagePct,
    SwapUsagePct,
    DiskUsagePct,
    DiskReadBytesPerSec,
    DiskWriteBytesPerSec,
    NetworkRxBytesPerSec,
    NetworkTxBytesPerSec,
    BatteryPct,
    GpuVramUsagePct,
    CpuTempC,
    GpuTempC,
}

impl MetricKind {
    /// Ordered list of every supported metric.
    pub const ALL: &'static [MetricKind] = &[
        MetricKind::CpuUsagePct,
        MetricKind::MemoryUsagePct,
        MetricKind::SwapUsagePct,
        MetricKind::DiskUsagePct,
        MetricKind::DiskReadBytesPerSec,
        MetricKind::DiskWriteBytesPerSec,
        MetricKind::NetworkRxBytesPerSec,
        MetricKind::NetworkTxBytesPerSec,
        MetricKind::BatteryPct,
        MetricKind::GpuVramUsagePct,
        MetricKind::CpuTempC,
        MetricKind::GpuTempC,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CpuUsagePct => "cpu_usage_pct",
            Self::MemoryUsagePct => "memory_usage_pct",
            Self::SwapUsagePct => "swap_usage_pct",
            Self::DiskUsagePct => "disk_usage_pct",
            Self::DiskReadBytesPerSec => "disk_read_bytes_per_sec",
            Self::DiskWriteBytesPerSec => "disk_write_bytes_per_sec",
            Self::NetworkRxBytesPerSec => "network_rx_bytes_per_sec",
            Self::NetworkTxBytesPerSec => "network_tx_bytes_per_sec",
            Self::BatteryPct => "battery_pct",
            Self::GpuVramUsagePct => "gpu_vram_usage_pct",
            Self::CpuTempC => "cpu_temp_c",
            Self::GpuTempC => "gpu_temp_c",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_lowercase().as_str() {
            "cpu_usage_pct" => Some(Self::CpuUsagePct),
            "memory_usage_pct" => Some(Self::MemoryUsagePct),
            "swap_usage_pct" => Some(Self::SwapUsagePct),
            "disk_usage_pct" => Some(Self::DiskUsagePct),
            "disk_read_bytes_per_sec" => Some(Self::DiskReadBytesPerSec),
            "disk_write_bytes_per_sec" => Some(Self::DiskWriteBytesPerSec),
            "network_rx_bytes_per_sec" => Some(Self::NetworkRxBytesPerSec),
            "network_tx_bytes_per_sec" => Some(Self::NetworkTxBytesPerSec),
            "battery_pct" => Some(Self::BatteryPct),
            "gpu_vram_usage_pct" => Some(Self::GpuVramUsagePct),
            "cpu_temp_c" => Some(Self::CpuTempC),
            "gpu_temp_c" => Some(Self::GpuTempC),
            _ => None,
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::CpuUsagePct => "CPU Usage",
            Self::MemoryUsagePct => "Memory Usage",
            Self::SwapUsagePct => "Swap / Pagefile Usage",
            Self::DiskUsagePct => "Disk Usage (Max Drive)",
            Self::DiskReadBytesPerSec => "Disk Read Throughput",
            Self::DiskWriteBytesPerSec => "Disk Write Throughput",
            Self::NetworkRxBytesPerSec => "Network Download",
            Self::NetworkTxBytesPerSec => "Network Upload",
            Self::BatteryPct => "Battery Level",
            Self::GpuVramUsagePct => "GPU VRAM Usage",
            Self::CpuTempC => "CPU Temperature",
            Self::GpuTempC => "GPU Temperature",
        }
    }

    pub fn unit(&self) -> &'static str {
        match self {
            Self::CpuUsagePct
            | Self::MemoryUsagePct
            | Self::SwapUsagePct
            | Self::DiskUsagePct
            | Self::BatteryPct
            | Self::GpuVramUsagePct => "%",
            Self::DiskReadBytesPerSec
            | Self::DiskWriteBytesPerSec
            | Self::NetworkRxBytesPerSec
            | Self::NetworkTxBytesPerSec => "B/s",
            Self::CpuTempC | Self::GpuTempC => "°C",
        }
    }

    /// Extract this metric's current value (if available on this host) from a snapshot.
    pub fn extract(&self, snapshot: &StatsSnapshot) -> Option<f64> {
        match self {
            Self::CpuUsagePct => Some(snapshot.cpu.total_usage_pct),
            Self::MemoryUsagePct => Some(snapshot.memory.usage_pct),
            Self::SwapUsagePct => Some(snapshot.memory.swap_usage_pct),
            Self::DiskUsagePct => snapshot
                .disks
                .iter()
                .map(|d| d.usage_pct)
                .reduce(f64::max),
            Self::DiskReadBytesPerSec => Some(snapshot.disk_io.read_bytes_per_sec),
            Self::DiskWriteBytesPerSec => Some(snapshot.disk_io.write_bytes_per_sec),
            Self::NetworkRxBytesPerSec => Some(snapshot.network_total.rx_bytes_per_sec),
            Self::NetworkTxBytesPerSec => Some(snapshot.network_total.tx_bytes_per_sec),
            Self::BatteryPct => snapshot.battery.as_ref().map(|b| b.percent as f64),
            Self::GpuVramUsagePct => snapshot
                .gpus
                .iter()
                .filter_map(|g| g.vram_usage_pct)
                .reduce(f64::max),
            Self::CpuTempC => snapshot.sensors.cpu_temp_c,
            Self::GpuTempC => snapshot.sensors.gpu_temp_c,
        }
    }
}

/// CPU utilization and topology snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CpuStats {
    pub total_usage_pct: f64,
    pub user_pct: f64,
    pub kernel_pct: f64,
    pub idle_pct: f64,
    pub logical_cores: u32,
}

/// System-wide kernel object counts (via single `GetPerformanceInfo` syscall on Windows).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SystemTotals {
    pub process_count: u32,
    pub thread_count: u32,
    pub handle_count: u32,
}

/// Static/slow-changing host metadata for the stats overview panel.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostInfo {
    pub hostname: String,
    pub os_name: String,
    pub arch: String,
    pub logical_cores: u32,
}

/// Physical RAM and swap/pagefile usage snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MemoryStats {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub usage_pct: f64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_usage_pct: f64,
}

/// Single mounted logical volume/drive statistics.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiskVolumeStats {
    pub mount: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub usage_pct: f64,
}

/// Aggregate disk read/write throughput rates.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiskIoStats {
    pub read_bytes_total: u64,
    pub write_bytes_total: u64,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
}

/// Single active network interface snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkInterfaceStats {
    pub name: String,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub link_speed_bps: u64,
    pub is_up: bool,
}

/// Aggregated RX/TX totals across all non-loopback active interfaces.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkTotals {
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
}

/// Battery and power adapter snapshot (absent on desktops without a battery).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BatteryStats {
    pub percent: u8,
    pub ac_connected: bool,
    pub charging: bool,
    pub seconds_remaining: Option<u32>,
}

/// Graphics adapter VRAM utilization snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GpuStats {
    pub name: String,
    pub vendor: String,
    pub vram_total_bytes: u64,
    pub vram_used_bytes: Option<u64>,
    pub vram_usage_pct: Option<f64>,
    pub shared_memory_bytes: u64,
    pub is_discrete: bool,
}

/// Optional thermal sensor readings (populated when accessible without elevated WMI stalls).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SensorStats {
    pub cpu_temp_c: Option<f64>,
    pub gpu_temp_c: Option<f64>,
}

/// Compact summary for top resource-consuming processes (captured on-demand).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcessSummary {
    pub pid: u32,
    pub name: String,
    pub memory_bytes: u64,
}

/// Complete point-in-time system telemetry snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StatsSnapshot {
    pub timestamp_unix_ms: i64,
    pub uptime_secs: u64,
    pub cpu: CpuStats,
    pub memory: MemoryStats,
    pub disks: Vec<DiskVolumeStats>,
    pub disk_io: DiskIoStats,
    pub network: Vec<NetworkInterfaceStats>,
    pub network_total: NetworkTotals,
    pub battery: Option<BatteryStats>,
    pub gpus: Vec<GpuStats>,
    pub sensors: SensorStats,
    #[serde(default)]
    pub system_totals: SystemTotals,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_processes: Vec<ProcessSummary>,
}

/// Format an uptime duration in seconds as a compact human-readable string (e.g. `2d 4h 15m`).
pub fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m {}s", secs % 60)
    }
}

/// Collect lightweight host metadata without spawning subprocesses.
pub fn collect_host_info() -> HostInfo {
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_string());
    let logical_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    HostInfo {
        hostname,
        os_name: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        logical_cores,
    }
}

/// Compact helper rounding floats to 2 decimal places for clean JSON payloads.
pub fn round2(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 100.0).round() / 100.0
}

/// Compute safe percentage in `[0.0, 100.0]`.
pub fn safe_pct(used: u64, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    round2(((used as f64) / (total as f64) * 100.0).clamp(0.0, 100.0))
}
