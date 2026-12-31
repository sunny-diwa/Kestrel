//! Lightweight native Windows system telemetry collectors (Win32 / IP Helper / DXGI).
//!
//! Uses direct OS APIs with delta state stored in-memory to avoid spawning PowerShell or WMI.
//! Non-Windows targets use a minimal zero-overhead stub so `cargo test` runs on any OS.

use std::time::{SystemTime, UNIX_EPOCH};

use super::metrics::StatsSnapshot;

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(windows)]
mod platform {
    use super::super::metrics::{
        round2, safe_pct, BatteryStats, CpuStats, DiskIoStats, DiskVolumeStats, GpuStats,
        MemoryStats, NetworkInterfaceStats, NetworkTotals, ProcessSummary, SensorStats,
        SystemTotals,
    };
    use super::*;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::time::Instant;
    use windows::core::{Interface, PCWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR,
    };
    use windows::Win32::Graphics::Dxgi::{
        CreateDXGIFactory1, IDXGIAdapter3, IDXGIFactory1, DXGI_MEMORY_SEGMENT_GROUP_LOCAL,
        DXGI_QUERY_VIDEO_MEMORY_INFO,
    };
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_TABLE2,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    use windows::Win32::System::ProcessStatus::{
        GetPerformanceInfo, GetProcessMemoryInfo, PERFORMANCE_INFORMATION, PROCESS_MEMORY_COUNTERS,
    };
    use windows::Win32::System::SystemInformation::{
        GetSystemInfo, GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO,
    };
    use windows::Win32::System::Threading::{
        GetSystemTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const DRIVE_FIXED: u32 = 3;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IOCTL_DISK_PERFORMANCE: u32 = 0x0007_0020;

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    fn utf16_cstr(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn to_wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub struct PlatformCollector {
        logical_cores: u32,
        last_cpu: Option<(u64, u64, u64)>, // (idle, kernel, user)
        last_disk_io: Option<(u64, u64, Instant)>,
        last_net_ifaces: HashMap<String, (u64, u64)>,
        last_net_ts: Option<Instant>,
    }

    impl PlatformCollector {
        pub fn new() -> Self {
            let mut sys_info = SYSTEM_INFO::default();
            unsafe { GetSystemInfo(&mut sys_info) };
            Self {
                logical_cores: sys_info.dwNumberOfProcessors.max(1),
                last_cpu: None,
                last_disk_io: None,
                last_net_ifaces: HashMap::new(),
                last_net_ts: None,
            }
        }

        fn sample_cpu(&mut self) -> CpuStats {
            let mut idle_ft = FILETIME::default();
            let mut kernel_ft = FILETIME::default();
            let mut user_ft = FILETIME::default();
            let ok = unsafe {
                GetSystemTimes(Some(&mut idle_ft), Some(&mut kernel_ft), Some(&mut user_ft))
            }
            .is_ok();
            if !ok {
                return CpuStats {
                    logical_cores: self.logical_cores,
                    ..Default::default()
                };
            }

            let idle = filetime_to_u64(idle_ft);
            let kernel = filetime_to_u64(kernel_ft);
            let user = filetime_to_u64(user_ft);

            let (total_usage_pct, user_pct, kernel_pct, idle_pct) =
                if let Some((prev_idle, prev_kernel, prev_user)) = self.last_cpu {
                    let d_idle = idle.saturating_sub(prev_idle);
                    // On Windows, GetSystemTimes kernel time INCLUDES idle time.
                    let d_kernel_incl = kernel.saturating_sub(prev_kernel);
                    let d_kernel_busy = d_kernel_incl.saturating_sub(d_idle);
                    let d_user = user.saturating_sub(prev_user);
                    let total = d_kernel_incl.saturating_add(d_user);
                    if total > 0 {
                        let idle_p = (d_idle as f64 / total as f64) * 100.0;
                        let user_p = (d_user as f64 / total as f64) * 100.0;
                        let kern_p = (d_kernel_busy as f64 / total as f64) * 100.0;
                        let usage = (100.0 - idle_p).clamp(0.0, 100.0);
                        (round2(usage), round2(user_p), round2(kern_p), round2(idle_p))
                    } else {
                        (0.0, 0.0, 0.0, 100.0)
                    }
                } else {
                    (0.0, 0.0, 0.0, 100.0)
                };

            self.last_cpu = Some((idle, kernel, user));
            CpuStats {
                total_usage_pct,
                user_pct,
                kernel_pct,
                idle_pct,
                logical_cores: self.logical_cores,
            }
        }

        fn sample_memory(&self) -> MemoryStats {
            let mut status = MEMORYSTATUSEX::default();
            status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
            if unsafe { GlobalMemoryStatusEx(&mut status) }.is_err() {
                return MemoryStats::default();
            }
            let total = status.ullTotalPhys;
            let avail = status.ullAvailPhys;
            let used = total.saturating_sub(avail);
            // GlobalMemoryStatusEx reports system commit limit/availability (RAM + pagefile),
            // not isolated free pagefile bytes. Report commit charge accurately.
            let commit_total = status.ullTotalPageFile;
            let commit_used = commit_total.saturating_sub(status.ullAvailPageFile);

            MemoryStats {
                total_bytes: total,
                used_bytes: used,
                available_bytes: avail,
                usage_pct: safe_pct(used, total),
                swap_total_bytes: commit_total,
                swap_used_bytes: commit_used,
                swap_usage_pct: safe_pct(commit_used, commit_total),
            }
        }

        fn sample_disks(&self) -> Vec<DiskVolumeStats> {
            let mut volumes = Vec::new();
            let mask = unsafe { GetLogicalDrives() };
            for i in 0..26u32 {
                if (mask & (1 << i)) == 0 {
                    continue;
                }
                let letter = (b'A' + i as u8) as char;
                let mount = format!("{letter}:\\");
                let wide = to_wide(&mount);
                if unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) } != DRIVE_FIXED {
                    continue;
                }
                let mut free_avail = 0u64;
                let mut total_bytes = 0u64;
                let mut total_free = 0u64;
                if unsafe {
                    GetDiskFreeSpaceExW(
                        PCWSTR(wide.as_ptr()),
                        Some(&mut free_avail),
                        Some(&mut total_bytes),
                        Some(&mut total_free),
                    )
                }
                .is_ok()
                    && total_bytes > 0
                {
                    let used = total_bytes.saturating_sub(free_avail);
                    volumes.push(DiskVolumeStats {
                        mount,
                        total_bytes,
                        used_bytes: used,
                        free_bytes: free_avail,
                        usage_pct: safe_pct(used, total_bytes),
                    });
                }
            }
            volumes
        }

        fn sample_disk_io(&mut self) -> DiskIoStats {
            // Aggregate IOCTL_DISK_PERFORMANCE across PhysicalDrive0..15 (first two i64 fields are BytesRead, BytesWritten).
            let mut read_total = 0u64;
            let mut write_total = 0u64;
            let mut any_drive = false;

            for drive_idx in 0..16u32 {
                let path = to_wide(&format!(r"\\.\PhysicalDrive{drive_idx}"));
                let handle = unsafe {
                    CreateFileW(
                        PCWSTR(path.as_ptr()),
                        0, // zero access allows querying geometry/performance counters without admin
                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                        None,
                        OPEN_EXISTING,
                        Default::default(),
                        None,
                    )
                };
                let Ok(h) = handle else {
                    continue;
                };
                if h == INVALID_HANDLE_VALUE {
                    continue;
                }

                let mut buf = [0u64; 16];
                let mut bytes_returned = 0u32;
                let ok = unsafe {
                    DeviceIoControl(
                        h,
                        IOCTL_DISK_PERFORMANCE,
                        None,
                        0,
                        Some(buf.as_mut_ptr() as *mut c_void),
                        (buf.len() * std::mem::size_of::<u64>()) as u32,
                        Some(&mut bytes_returned),
                        None,
                    )
                }
                .is_ok();
                unsafe {
                    let _ = CloseHandle(h);
                }
                if ok && bytes_returned >= 16 {
                    any_drive = true;
                    read_total = read_total.saturating_add(buf[0]);
                    write_total = write_total.saturating_add(buf[1]);
                }
            }

            if !any_drive {
                return DiskIoStats::default();
            }
            let now = Instant::now();
            let (read_bps, write_bps) = if let Some((prev_r, prev_w, prev_ts)) = self.last_disk_io {
                let dt = now.duration_since(prev_ts).as_secs_f64();
                if dt > 0.01 {
                    (
                        round2(read_total.saturating_sub(prev_r) as f64 / dt),
                        round2(write_total.saturating_sub(prev_w) as f64 / dt),
                    )
                } else {
                    (0.0, 0.0)
                }
            } else {
                (0.0, 0.0)
            };
            self.last_disk_io = Some((read_total, write_total, now));

            DiskIoStats {
                read_bytes_total: read_total,
                write_bytes_total: write_total,
                read_bytes_per_sec: read_bps,
                write_bytes_per_sec: write_bps,
            }
        }

        fn sample_network(&mut self) -> (Vec<NetworkInterfaceStats>, NetworkTotals) {
            let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
            let status = unsafe { GetIfTable2(&mut table_ptr) };
            if status != NO_ERROR || table_ptr.is_null() {
                return (Vec::new(), NetworkTotals::default());
            }

            let now = Instant::now();
            let dt = self
                .last_net_ts
                .map(|t| now.duration_since(t).as_secs_f64())
                .unwrap_or(0.0);

            let mut ifaces = Vec::new();
            let mut next_prev = HashMap::new();
            let mut total_rx = 0u64;
            let mut total_tx = 0u64;
            let mut total_rx_bps = 0.0f64;
            let mut total_tx_bps = 0.0f64;

            unsafe {
                let table = &*table_ptr;
                let rows = std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize);
                for row in rows {
                    if row.Type == IF_TYPE_SOFTWARE_LOOPBACK {
                        continue;
                    }
                    let is_up = row.OperStatus == IfOperStatusUp;
                    if !is_up {
                        continue;
                    }
                    let alias = utf16_cstr(&row.Alias);
                    let name = if alias.trim().is_empty() {
                        utf16_cstr(&row.Description)
                    } else {
                        alias
                    };
                    let rx = row.InOctets;
                    let tx = row.OutOctets;
                    let (rx_bps, tx_bps) = if dt > 0.01 {
                        if let Some(&(prx, ptx)) = self.last_net_ifaces.get(&name) {
                            (
                                round2(rx.saturating_sub(prx) as f64 / dt),
                                round2(tx.saturating_sub(ptx) as f64 / dt),
                            )
                        } else {
                            (0.0, 0.0)
                        }
                    } else {
                        (0.0, 0.0)
                    };

                    total_rx = total_rx.saturating_add(rx);
                    total_tx = total_tx.saturating_add(tx);
                    total_rx_bps += rx_bps;
                    total_tx_bps += tx_bps;
                    next_prev.insert(name.clone(), (rx, tx));

                    ifaces.push(NetworkInterfaceStats {
                        name,
                        rx_bytes_total: rx,
                        tx_bytes_total: tx,
                        rx_bytes_per_sec: rx_bps,
                        tx_bytes_per_sec: tx_bps,
                        link_speed_bps: row.TransmitLinkSpeed,
                        is_up,
                    });
                }
                FreeMibTable(table_ptr as *const c_void);
            }

            self.last_net_ifaces = next_prev;
            self.last_net_ts = Some(now);

            (
                ifaces,
                NetworkTotals {
                    rx_bytes_total: total_rx,
                    tx_bytes_total: total_tx,
                    rx_bytes_per_sec: round2(total_rx_bps),
                    tx_bytes_per_sec: round2(total_tx_bps),
                },
            )
        }

        fn sample_battery(&self) -> Option<BatteryStats> {
            let mut power = SYSTEM_POWER_STATUS::default();
            if unsafe { GetSystemPowerStatus(&mut power) }.is_err() {
                return None;
            }
            // 128 = no system battery, 255 = unknown
            if power.BatteryFlag == 128 || power.BatteryFlag == 255 || (power.BatteryFlag & 128) != 0
            {
                return None;
            }
            let percent = if power.BatteryLifePercent <= 100 {
                power.BatteryLifePercent
            } else {
                0
            };
            let seconds_remaining = if power.BatteryLifeTime != u32::MAX {
                Some(power.BatteryLifeTime)
            } else {
                None
            };
            Some(BatteryStats {
                percent,
                ac_connected: power.ACLineStatus == 1,
                charging: (power.BatteryFlag & 8) != 0,
                seconds_remaining,
            })
        }

        fn sample_gpus(&self) -> Vec<GpuStats> {
            let Ok(factory) = (unsafe { CreateDXGIFactory1::<IDXGIFactory1>() }) else {
                return Vec::new();
            };
            let mut gpus = Vec::new();
            let mut idx = 0u32;
            while let Ok(adapter) = unsafe { factory.EnumAdapters1(idx) } {
                if let Ok(desc) = unsafe { adapter.GetDesc1() } {
                    let is_software = (desc.Flags & 0x2) != 0 || desc.VendorId == 0x1414;
                    if !is_software {
                        let name = utf16_cstr(&desc.Description).trim().to_string();
                        let vendor = crate::hardware::vendor_name_from_id(desc.VendorId);
                        let vram_total = desc.DedicatedVideoMemory as u64;
                        let mut vram_used = None;
                        if let Ok(adapter3) = adapter.cast::<IDXGIAdapter3>() {
                            let mut info = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
                            if unsafe {
                                adapter3.QueryVideoMemoryInfo(
                                    0,
                                    DXGI_MEMORY_SEGMENT_GROUP_LOCAL,
                                    &mut info,
                                )
                            }
                            .is_ok()
                            {
                                vram_used = Some(info.CurrentUsage);
                            }
                        }
                        let vram_usage_pct =
                            vram_used.map(|used| safe_pct(used, vram_total));
                        let is_discrete = desc.VendorId == 0x10DE || vram_total >= 1024 * 1024 * 1024;
                        gpus.push(GpuStats {
                            name,
                            vendor,
                            vram_total_bytes: vram_total,
                            vram_used_bytes: vram_used,
                            vram_usage_pct,
                            shared_memory_bytes: desc.SharedSystemMemory as u64,
                            is_discrete,
                        });
                    }
                }
                idx += 1;
            }
            gpus
        }

        fn sample_system_totals(&self) -> SystemTotals {
            let mut info = PERFORMANCE_INFORMATION::default();
            info.cb = std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32;
            if unsafe { GetPerformanceInfo(&mut info, info.cb) }.is_ok() {
                SystemTotals {
                    process_count: info.ProcessCount,
                    thread_count: info.ThreadCount,
                    handle_count: info.HandleCount,
                }
            } else {
                SystemTotals::default()
            }
        }

        fn sample_top_processes(&self, limit: usize) -> Vec<ProcessSummary> {
            let Ok(snap): Result<HANDLE, _> =
                (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })
            else {
                return Vec::new();
            };
            if snap == INVALID_HANDLE_VALUE {
                return Vec::new();
            }

            let mut entry = PROCESSENTRY32W::default();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut list = Vec::new();

            if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
                loop {
                    let pid = entry.th32ProcessID;
                    let mut memory_bytes = 0u64;
                    if let Ok(ph) =
                        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
                    {
                        let mut pmc = PROCESS_MEMORY_COUNTERS::default();
                        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                        if unsafe { GetProcessMemoryInfo(ph, &mut pmc, pmc.cb) }.is_ok() {
                            memory_bytes = pmc.WorkingSetSize as u64;
                        }
                        unsafe {
                            let _ = CloseHandle(ph);
                        }
                    }
                    list.push(ProcessSummary {
                        pid,
                        name: utf16_cstr(&entry.szExeFile),
                        memory_bytes,
                    });
                    if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                        break;
                    }
                }
            }
            unsafe {
                let _ = CloseHandle(snap);
            }

            list.sort_by(|a, b| b.memory_bytes.cmp(&a.memory_bytes));
            list.truncate(limit);
            list
        }

        pub fn collect(&mut self, include_processes: bool, process_limit: usize) -> StatsSnapshot {
            let cpu = self.sample_cpu();
            let memory = self.sample_memory();
            let disks = self.sample_disks();
            let disk_io = self.sample_disk_io();
            let (network, network_total) = self.sample_network();
            let battery = self.sample_battery();
            let gpus = self.sample_gpus();
            let system_totals = self.sample_system_totals();
            let top_processes = if include_processes {
                self.sample_top_processes(process_limit)
            } else {
                Vec::new()
            };

            StatsSnapshot {
                timestamp_unix_ms: now_unix_ms(),
                uptime_secs: unsafe { GetTickCount64() } / 1000,
                cpu,
                memory,
                disks,
                disk_io,
                network,
                network_total,
                battery,
                gpus,
                sensors: SensorStats::default(),
                system_totals,
                top_processes,
            }
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::super::metrics::{
        CpuStats, DiskIoStats, MemoryStats, NetworkTotals, SensorStats, SystemTotals,
    };
    use super::*;

    pub struct PlatformCollector {
        logical_cores: u32,
    }

    impl PlatformCollector {
        pub fn new() -> Self {
            let cores = std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(1);
            Self {
                logical_cores: cores,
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

/// Cross-platform stats collector backed by zero-dependency Win32/DXGI APIs on Windows.
pub struct WindowsStatsCollector {
    inner: platform::PlatformCollector,
}

impl Default for WindowsStatsCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsStatsCollector {
    pub fn new() -> Self {
        Self {
            inner: platform::PlatformCollector::new(),
        }
    }

    /// Capture a single lightweight snapshot. Set `include_processes = true` only on demand.
    pub fn collect(&mut self, include_processes: bool, process_limit: usize) -> StatsSnapshot {
        self.inner.collect(include_processes, process_limit)
    }
}
