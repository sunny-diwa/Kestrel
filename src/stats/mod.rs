//! Cross-platform Windows, Linux & macOS system stats tracking, alarms, and health checks.

pub mod alarms;
pub mod analytics;
pub mod export;
pub mod health_check;
pub mod linux;
pub mod macos;
pub mod metrics;
pub mod notifications;
pub mod service;
pub mod windows;

pub use alarms::{
    default_alarm_rules, AlarmEngine, AlarmEvent, AlarmOperator, AlarmRule, AlarmRuleStatus,
    AlarmSeverity, AlarmState,
};
pub use analytics::{MetricSummary, MetricTrend, RollingAnalytics, StatsSummary};
pub use export::{build_diagnostic_context, export_history_csv, export_history_json};
pub use health_check::{run_health_check_once, HealthCheckConfig, HealthCheckOutcome};
pub use linux::LinuxStatsCollector;
pub use macos::MacOsStatsCollector;
pub use metrics::{
    collect_host_info, format_uptime, BatteryStats, CpuStats, DiskIoStats, DiskVolumeStats,
    GpuStats, HostInfo, MemoryStats, MetricKind, NetworkInterfaceStats, NetworkTotals,
    ProcessSummary, SensorStats, StatsSnapshot, SystemTotals,
};
pub use notifications::{
    default_desktop_alarm_sink, AlarmDispatcher, AlarmSink, JsonlFileAlarmSink,
    LinuxNotifyAlarmSink, TracingAlarmSink, WebhookAlarmSink, WindowsToastAlarmSink,
};
pub use service::{StatsConfig, StatsEventCallback, StatsService};
pub use windows::WindowsStatsCollector;

#[cfg(target_os = "linux")]
pub type PlatformStatsCollector = LinuxStatsCollector;

#[cfg(target_os = "macos")]
pub type PlatformStatsCollector = MacOsStatsCollector;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub type PlatformStatsCollector = WindowsStatsCollector;
