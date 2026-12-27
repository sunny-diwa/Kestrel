//! Windows system stats tracking and per-metric alarm subsystem (inspired by `exelban/stats`).

pub mod alarms;
pub mod metrics;
pub mod service;
pub mod windows;

pub use alarms::{
    default_alarm_rules, AlarmEngine, AlarmEvent, AlarmOperator, AlarmRule, AlarmRuleStatus,
    AlarmSeverity, AlarmState,
};
pub use metrics::{
    BatteryStats, CpuStats, DiskIoStats, DiskVolumeStats, GpuStats, MemoryStats, MetricKind,
    NetworkInterfaceStats, NetworkTotals, ProcessSummary, SensorStats, StatsSnapshot,
};
pub use service::{StatsConfig, StatsEventCallback, StatsService};
pub use windows::WindowsStatsCollector;
