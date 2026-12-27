//! Hardware detection engine for FixAI.
//!
//! On Windows queries:
//! - System RAM via Win32 `GlobalMemoryStatusEx` (enforcing the 16 GB RAM gate).
//! - 64-bit dedicated VRAM and GPU vendor IDs via DXGI (`IDXGIFactory1` / `IDXGIAdapter1::GetDesc1`).
//! - Battery presence via Win32 `GetSystemPowerStatus`.
//! - Free disk space via Win32 `GetDiskFreeSpaceExW`.
//! - CUDA 13/12, Vulkan, and AVX2 availability.
//!
//! On non-Windows hosts provides safe deterministic fallbacks so tests and dev builds run cleanly.

use std::path::Path;

use serde::{Deserialize, Serialize};

pub const GIB_BYTES: u64 = 1024 * 1024 * 1024;
pub const MIN_OFFLINE_RAM_GB: u64 = 16;
pub const MIN_OFFLINE_RAM_BYTES: u64 = MIN_OFFLINE_RAM_GB * GIB_BYTES;
pub const OFFLINE_RAM_GATE_MESSAGE: &str =
    "Requires 16 GB+ RAM. Please use Cloud AI or External Local Server.";

pub const VENDOR_NVIDIA: u32 = 0x10DE;
pub const VENDOR_AMD: u32 = 0x1002;
pub const VENDOR_INTEL: u32 = 0x8086;
pub const VENDOR_MICROSOFT: u32 = 0x1414;

pub const DXGI_ADAPTER_FLAG_SOFTWARE: u32 = 0x2;
pub const DISCRETE_VRAM_THRESHOLD_BYTES: u64 = GIB_BYTES;

/// Enumerated DXGI graphics adapter descriptor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GPUInfo {
    pub name: String,
    pub vendor_id: u32,
    pub vendor_name: String,
    #[serde(default)]
    pub device_id: u32,
    #[serde(default)]
    pub dedicated_vram_bytes: u64,
    #[serde(default)]
    pub dedicated_vram_gb: f64,
    #[serde(default)]
    pub shared_system_memory_bytes: u64,
    #[serde(default)]
    pub is_discrete: bool,
    #[serde(default)]
    pub is_software: bool,
}

/// Normalized hardware capabilities and offline AI eligibility assessment.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HardwareInfo {
    pub total_ram_bytes: u64,
    pub total_ram_gb: f64,
    pub builtin_offline_eligible: bool,
    pub offline_disabled_reason: Option<String>,
    pub gpus: Vec<GPUInfo>,
    pub primary_gpu: Option<GPUInfo>,
    pub max_dedicated_vram_bytes: u64,
    pub max_dedicated_vram_gb: f64,
    pub is_laptop: bool,
    pub has_battery: bool,
    pub disk_free_bytes: u64,
    pub disk_total_bytes: u64,
    pub cuda_available: bool,
    pub cuda_version: Option<String>,
    pub vulkan_available: bool,
    pub avx2_available: bool,
    pub preferred_backend: String,
    pub fallback_backend: String,
    pub recommended_offline_tier: Option<String>,
    pub warnings: Vec<String>,
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

pub fn vendor_name_from_id(vendor_id: u32) -> String {
    match vendor_id {
        VENDOR_NVIDIA => "NVIDIA".to_string(),
        VENDOR_AMD => "AMD".to_string(),
        VENDOR_INTEL => "Intel".to_string(),
        VENDOR_MICROSOFT => "Microsoft".to_string(),
        other => format!("0x{other:04X}"),
    }
}

/// Normalize raw DXGI adapter fields into a typed `GPUInfo`.
pub fn classify_gpu(
    description: &str,
    vendor_id: u32,
    device_id: u32,
    dedicated_vram_bytes: u64,
    shared_system_memory_bytes: u64,
    flags: u32,
) -> GPUInfo {
    let is_software = (flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0 || vendor_id == VENDOR_MICROSOFT;
    let vendor_name = vendor_name_from_id(vendor_id);
    let lower_name = description.to_lowercase();

    let is_discrete = if is_software {
        false
    } else if vendor_id == VENDOR_NVIDIA {
        true
    } else if vendor_id == VENDOR_AMD {
        dedicated_vram_bytes >= DISCRETE_VRAM_THRESHOLD_BYTES
            && !lower_name.contains("radeon(tm) graphics")
            && !lower_name.contains("radeon graphics")
    } else if vendor_id == VENDOR_INTEL {
        lower_name.contains("arc") || dedicated_vram_bytes >= DISCRETE_VRAM_THRESHOLD_BYTES
    } else {
        dedicated_vram_bytes >= DISCRETE_VRAM_THRESHOLD_BYTES
    };

    GPUInfo {
        name: description.trim().to_string(),
        vendor_id,
        vendor_name,
        device_id,
        dedicated_vram_bytes,
        dedicated_vram_gb: round2(dedicated_vram_bytes as f64 / GIB_BYTES as f64),
        shared_system_memory_bytes,
        is_discrete,
        is_software,
    }
}

/// Enforce the strict 16 GB minimum system RAM gate for Built-in Offline AI.
pub fn is_offline_ai_eligible(total_ram_bytes: u64) -> bool {
    total_ram_bytes >= MIN_OFFLINE_RAM_BYTES
}

/// Select the highest offline GGUF tier matching RAM and 64-bit VRAM limits.
pub fn recommend_offline_tier(total_ram_bytes: u64, max_vram_bytes: u64) -> Option<String> {
    if !is_offline_ai_eligible(total_ram_bytes) {
        return None;
    }

    let ram_gb = total_ram_bytes as f64 / GIB_BYTES as f64;
    let vram_gb = max_vram_bytes as f64 / GIB_BYTES as f64;

    if vram_gb >= 32.0 && ram_gb >= 64.0 {
        Some("vram_32gb".to_string())
    } else if vram_gb >= 24.0 && ram_gb >= 32.0 {
        Some("vram_24gb".to_string())
    } else if vram_gb >= 16.0 && ram_gb >= 32.0 {
        Some("vram_16gb".to_string())
    } else if vram_gb >= 12.0 {
        Some("vram_12gb".to_string())
    } else if vram_gb >= 8.0 {
        Some("vram_8gb".to_string())
    } else if vram_gb >= 6.0 {
        Some("vram_6gb".to_string())
    } else {
        Some("vram_4gb".to_string())
    }
}

/// Return `(preferred_backend, fallback_backend)` following the FixAI fallback order.
pub fn select_backend_preferences(
    gpus: &[GPUInfo],
    cuda_version: Option<&str>,
    vulkan_available: bool,
) -> (String, String) {
    if gpus.iter().any(|g| !g.is_software && g.vendor_id == VENDOR_NVIDIA) {
        let preferred = cuda_version
            .map(|s| s.to_string())
            .unwrap_or_else(|| if vulkan_available { "vulkan" } else { "cpu" }.to_string());
        let fallback = if preferred.starts_with("cuda") && vulkan_available {
            "vulkan".to_string()
        } else {
            "cpu".to_string()
        };
        return (preferred, fallback);
    }

    if gpus
        .iter()
        .any(|g| !g.is_software && (g.vendor_id == VENDOR_AMD || g.vendor_id == VENDOR_INTEL))
    {
        return if vulkan_available {
            ("vulkan".to_string(), "cpu".to_string())
        } else {
            ("cpu".to_string(), "cpu".to_string())
        };
    }

    ("cpu".to_string(), "cpu".to_string())
}

/// Choose the best hardware GPU (preferring discrete over integrated over software).
pub fn select_primary_gpu(gpus: &[GPUInfo]) -> Option<GPUInfo> {
    gpus.iter()
        .filter(|g| !g.is_software)
        .max_by_key(|g| {
            (
                if g.is_discrete { 1u8 } else { 0u8 },
                if g.vendor_id == VENDOR_NVIDIA { 1u8 } else { 0u8 },
                g.dedicated_vram_bytes,
            )
        })
        .cloned()
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, IDXGIFactory1};
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows::Win32::System::LibraryLoader::LoadLibraryW;
    use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows::Win32::System::Threading::{IsProcessorFeaturePresent, PF_AVX2_INSTRUCTIONS_AVAILABLE};

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn query_system_ram_bytes() -> anyhow::Result<u64> {
        let mut status = MEMORYSTATUSEX::default();
        status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        unsafe { GlobalMemoryStatusEx(&mut status)? };
        Ok(status.ullTotalPhys)
    }

    pub fn query_dxgi_adapters() -> anyhow::Result<Vec<GPUInfo>> {
        let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1()? };
        let mut adapters = Vec::new();
        let mut idx = 0u32;
        loop {
            match unsafe { factory.EnumAdapters1(idx) } {
                Ok(adapter) => {
                    if let Ok(desc) = unsafe { adapter.GetDesc1() } {
                        let nul = desc
                            .Description
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(desc.Description.len());
                        let name = String::from_utf16_lossy(&desc.Description[..nul]);
                        adapters.push(classify_gpu(
                            &name,
                            desc.VendorId,
                            desc.DeviceId,
                            desc.DedicatedVideoMemory as u64,
                            desc.SharedSystemMemory as u64,
                            desc.Flags,
                        ));
                    }
                    idx += 1;
                }
                Err(_) => break,
            }
        }
        Ok(adapters)
    }

    pub fn query_battery_present() -> anyhow::Result<bool> {
        let mut power = SYSTEM_POWER_STATUS::default();
        unsafe { GetSystemPowerStatus(&mut power)? };
        Ok(power.BatteryFlag != 128 && power.BatteryFlag != 255 && (power.BatteryFlag & 128) == 0)
    }

    pub fn query_disk_space(target_path: Option<&Path>) -> anyhow::Result<(u64, u64)> {
        let mut resolved = target_path
            .map(|p| p.to_path_buf())
            .unwrap_or_else(crate::db::get_app_data_dir);
        while !resolved.exists() {
            match resolved.parent() {
                Some(p) if p != resolved => resolved = p.to_path_buf(),
                _ => break,
            }
        }
        let wide = to_wide(&resolved.to_string_lossy());
        let mut free_avail = 0u64;
        let mut total_bytes = 0u64;
        let mut total_free = 0u64;
        unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(wide.as_ptr()),
                Some(&mut free_avail),
                Some(&mut total_bytes),
                Some(&mut total_free),
            )?;
        }
        Ok((free_avail, total_bytes))
    }

    fn can_load_dll(name: &str) -> bool {
        let wide = to_wide(name);
        match unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) } {
            Ok(hmodule) => {
                unsafe {
                    let _ = windows::Win32::Foundation::FreeLibrary(hmodule);
                }
                true
            }
            Err(_) => false,
        }
    }

    pub fn detect_backends(gpus: &[GPUInfo]) -> (bool, Option<String>, bool, bool) {
        let has_nvidia = gpus.iter().any(|g| g.vendor_id == VENDOR_NVIDIA && !g.is_software);
        let (cuda_available, cuda_version) = if has_nvidia && can_load_dll("nvcuda.dll") {
            if can_load_dll("cudart64_13.dll") || can_load_dll("cudart64_130.dll") {
                (true, Some("cuda13".to_string()))
            } else {
                (true, Some("cuda12".to_string()))
            }
        } else {
            (false, None)
        };
        let vulkan_available = can_load_dll("vulkan-1.dll");
        let avx2_available =
            unsafe { IsProcessorFeaturePresent(PF_AVX2_INSTRUCTIONS_AVAILABLE).as_bool() };
        (cuda_available, cuda_version, vulkan_available, avx2_available)
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub fn query_system_ram_bytes() -> anyhow::Result<u64> {
        Ok(0)
    }

    pub fn query_dxgi_adapters() -> anyhow::Result<Vec<GPUInfo>> {
        Ok(Vec::new())
    }

    pub fn query_battery_present() -> anyhow::Result<bool> {
        Ok(false)
    }

    pub fn query_disk_space(_target_path: Option<&Path>) -> anyhow::Result<(u64, u64)> {
        Ok((0, 0))
    }

    pub fn detect_backends(_gpus: &[GPUInfo]) -> (bool, Option<String>, bool, bool) {
        (false, None, false, false)
    }
}

pub fn query_disk_space(target_path: Option<&Path>) -> (u64, u64) {
    platform::query_disk_space(target_path).unwrap_or((0, 0))
}

/// Collect hardware capabilities with resilient partial-failure fallbacks.
pub fn detect_hardware(target_path: Option<&Path>) -> HardwareInfo {
    let mut warnings = Vec::new();

    let total_ram_bytes = match platform::query_system_ram_bytes() {
        Ok(v) => v,
        Err(e) => {
            warnings.push(format!("RAM detection failed: {e}"));
            0
        }
    };

    let total_ram_gb = if total_ram_bytes > 0 {
        round2(total_ram_bytes as f64 / GIB_BYTES as f64)
    } else {
        0.0
    };
    let builtin_offline_eligible = is_offline_ai_eligible(total_ram_bytes);
    let offline_disabled_reason = if builtin_offline_eligible {
        None
    } else {
        Some(OFFLINE_RAM_GATE_MESSAGE.to_string())
    };

    let gpus = match platform::query_dxgi_adapters() {
        Ok(v) => v,
        Err(e) => {
            warnings.push(format!(
                "DXGI GPU detection failed; falling back to CPU tier: {e}"
            ));
            Vec::new()
        }
    };

    let primary_gpu = select_primary_gpu(&gpus);
    let max_dedicated_vram_bytes = primary_gpu
        .as_ref()
        .map(|g| g.dedicated_vram_bytes)
        .unwrap_or(0);
    let max_dedicated_vram_gb = round2(max_dedicated_vram_bytes as f64 / GIB_BYTES as f64);

    let has_battery = match platform::query_battery_present() {
        Ok(v) => v,
        Err(e) => {
            warnings.push(format!("Battery detection failed: {e}"));
            false
        }
    };

    let (disk_free_bytes, disk_total_bytes) = match platform::query_disk_space(target_path) {
        Ok(v) => v,
        Err(e) => {
            warnings.push(format!("Disk space detection failed: {e}"));
            (0, 0)
        }
    };

    let (cuda_available, cuda_version, vulkan_available, avx2_available) =
        platform::detect_backends(&gpus);

    let (preferred_backend, fallback_backend) =
        select_backend_preferences(&gpus, cuda_version.as_deref(), vulkan_available);
    let recommended_offline_tier =
        recommend_offline_tier(total_ram_bytes, max_dedicated_vram_bytes);

    HardwareInfo {
        total_ram_bytes,
        total_ram_gb,
        builtin_offline_eligible,
        offline_disabled_reason,
        gpus,
        primary_gpu,
        max_dedicated_vram_bytes,
        max_dedicated_vram_gb,
        is_laptop: has_battery,
        has_battery,
        disk_free_bytes,
        disk_total_bytes,
        cuda_available,
        cuda_version,
        vulkan_available,
        avx2_available,
        preferred_backend,
        fallback_backend,
        recommended_offline_tier,
        warnings,
    }
}
