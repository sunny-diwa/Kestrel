//! Ed25519 offline manifest verification, Zip-Slip protection, and storage upgrade math.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zip::ZipArchive;

use crate::db::get_app_data_dir;
use crate::hardware::{query_disk_space, HardwareInfo, GIB_BYTES};

pub const PUBLIC_KEY_B64: &str = "mbhGfkgVtTnWFo36oCmAfysUP8B49RQ+n5rXw2xbnhI=";
pub const MANIFEST_URL: &str =
    "https://raw.githubusercontent.com/Akshit-yadav-01/FixAI/main/config/offline_manifest.json";
pub const SIGNATURE_URL: &str =
    "https://raw.githubusercontent.com/Akshit-yadav-01/FixAI/main/config/offline_manifest.json.sig";
pub const FETCH_TIMEOUT_SECONDS: u64 = 8;
pub const DEFAULT_DOWNLOAD_BUFFER_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

pub const NETWORK_RETRY_GUIDANCE: &str =
    "No internet connection detected. Please connect to the internet to set up AI engine \
     (tip: if Wi-Fi is not working on this PC, you can use USB or Bluetooth tethering from your mobile phone).";

#[derive(Debug, Error)]
#[error("{0}")]
pub struct ManifestVerificationError(pub String);

#[derive(Debug, Error)]
#[error("{0}")]
pub struct ZipSlipError(pub String);

/// Disk space calculation for offline GGUF model upgrades.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageUpgradePlan {
    pub new_model_size_bytes: u64,
    pub current_model_size_bytes: u64,
    pub download_buffer_bytes: u64,
    pub net_storage_difference_bytes: i128,
    pub peak_staging_storage_required_bytes: u64,
    pub net_difference_label: String,
    pub has_sufficient_space: Option<bool>,
}

/// Move a file atomically when on the same volume, falling back to copy + remove across drives.
pub fn rename_or_copy_and_remove(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            fs::copy(src, dst)?;
            let _ = fs::remove_file(src);
            Ok(())
        }
    }
}

/// Validate `offline_manifest.json` bytes against an Ed25519 signature (raw 64-byte or base64).
pub fn verify_offline_manifest(
    manifest_bytes: &[u8],
    signature_bytes: &[u8],
    public_key_b64: &str,
) -> bool {
    let pub_raw = match BASE64.decode(public_key_b64.trim()) {
        Ok(b) if b.len() == 32 => b,
        _ => return false,
    };
    let pub_arr: [u8; 32] = match pub_raw.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let verifying_key = match VerifyingKey::from_bytes(&pub_arr) {
        Ok(k) => k,
        Err(_) => return false,
    };

    let decoded_sig: Vec<u8>;
    let sig_slice: &[u8] = if signature_bytes.len() == 64 {
        signature_bytes
    } else {
        let trimmed = String::from_utf8_lossy(signature_bytes);
        match BASE64.decode(trimmed.trim()) {
            Ok(b) if b.len() == 64 => {
                decoded_sig = b;
                &decoded_sig
            }
            _ => return false,
        }
    };

    let sig_arr: [u8; 64] = match sig_slice.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let signature = Signature::from_bytes(&sig_arr);
    verifying_key.verify(manifest_bytes, &signature).is_ok()
}

/// Compute lowercase hexadecimal SHA-256 digest of a file using streaming 1 MiB reads.
pub fn compute_file_sha256(file_path: &Path) -> Result<String> {
    let mut file = File::open(file_path)
        .with_context(|| format!("Failed to open {} for SHA-256", file_path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verify a file's SHA-256 digest matches `expected_sha256` (case-insensitive).
pub fn verify_file_sha256(file_path: &Path, expected_sha256: &str) -> bool {
    let cleaned = expected_sha256.trim().to_lowercase();
    if cleaned.is_empty() || cleaned.starts_with('<') || !file_path.is_file() {
        return false;
    }
    compute_file_sha256(file_path)
        .map(|actual| actual == cleaned)
        .unwrap_or(false)
}

/// Extract a zip archive while strictly preventing Zip-Slip path traversal, symlinks, and zip bombs.
pub fn safe_extract_zip(zip_path: &Path, dest_dir: &Path) -> Result<Vec<PathBuf>> {
    const MAX_ZIP_ENTRIES: usize = 2048;
    const MAX_ENTRY_BYTES: u64 = 1024 * 1024 * 1024;
    const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

    fs::create_dir_all(dest_dir)?;
    let dest_root = fs::canonicalize(dest_dir)?;
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)?;
    if archive.len() > MAX_ZIP_ENTRIES {
        bail!("Zip archive exceeds maximum entry count ({MAX_ZIP_ENTRIES}).");
    }

    // Pass 1: validate every member path, symlink mode, and declared size before writing anything
    let mut total_declared: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        if entry
            .unix_mode()
            .map(|m| (m & 0o170000) == 0o120000)
            .unwrap_or(false)
        {
            return Err(ZipSlipError(format!(
                "Blocked symlink entry in zip archive: {}",
                entry.name()
            ))
            .into());
        }
        if entry.size() > MAX_ENTRY_BYTES {
            bail!("Zip entry '{}' exceeds single-file size limit.", entry.name());
        }
        total_declared = total_declared
            .checked_add(entry.size())
            .ok_or_else(|| anyhow::anyhow!("Zip archive size overflow."))?;
        if total_declared > MAX_TOTAL_BYTES {
            bail!("Zip archive exceeds maximum total uncompressed size limit.");
        }
        let Some(rel_path) = entry.enclosed_name() else {
            return Err(ZipSlipError(format!(
                "Blocked Zip-Slip path traversal entry: {}",
                entry.name()
            ))
            .into());
        };
        let target = dest_root.join(rel_path);
        if !target.starts_with(&dest_root) {
            return Err(ZipSlipError(format!(
                "Blocked Zip-Slip path traversal entry: {}",
                entry.name()
            ))
            .into());
        }
    }

    // Pass 2: extract with runtime byte cap (do not trust zip headers alone)
    let mut extracted = Vec::new();
    let mut total_written: u64 = 0;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let mode = entry.unix_mode();
        let rel_path = entry
            .enclosed_name()
            .expect("validated enclosed_name in pass 1");
        let target = dest_root.join(rel_path);
        if entry.is_dir() {
            fs::create_dir_all(&target)?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = File::create(&target)?;
        let remaining_total = MAX_TOTAL_BYTES.saturating_sub(total_written);
        let limit = remaining_total.min(MAX_ENTRY_BYTES);
        let mut limited = io::Read::take(&mut entry, limit.saturating_add(1));
        let written = io::copy(&mut limited, &mut out)?;
        if written > limit {
            drop(out);
            let _ = fs::remove_file(&target);
            bail!("Zip entry exceeded uncompressed size limit during extraction.");
        }
        total_written = total_written.saturating_add(written);
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            let exec_bits = m & 0o111;
            if exec_bits != 0 {
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o644 | exec_bits));
            }
        }
        #[cfg(not(unix))]
        let _ = mode;
        extracted.push(target);
    }

    Ok(extracted)
}

/// Calculate net storage difference and peak staging disk requirement for model upgrades.
pub fn calculate_upgrade_storage(
    new_model_size_bytes: u64,
    current_model_size_bytes: u64,
    download_buffer_bytes: u64,
    free_disk_bytes: Option<u64>,
) -> StorageUpgradePlan {
    let net_diff = new_model_size_bytes as i128 - current_model_size_bytes as i128;
    let peak_required = new_model_size_bytes.saturating_add(download_buffer_bytes);
    let abs_gb = (net_diff.unsigned_abs() as f64) / (GIB_BYTES as f64);
    let label = if net_diff >= 0 {
        format!("+{abs_gb:.1} GB required")
    } else {
        format!("-{abs_gb:.1} GB freed")
    };
    let has_sufficient_space = free_disk_bytes.map(|free| free > peak_required);

    StorageUpgradePlan {
        new_model_size_bytes,
        current_model_size_bytes,
        download_buffer_bytes,
        net_storage_difference_bytes: net_diff,
        peak_staging_storage_required_bytes: peak_required,
        net_difference_label: label,
        has_sufficient_space,
    }
}

pub fn get_default_manifest_cache_dir() -> PathBuf {
    get_app_data_dir().join("manifests")
}

pub fn get_default_offline_fallback_path() -> PathBuf {
    PathBuf::from("config").join("offline_manifest.fallback.json")
}

#[derive(Debug, Clone)]
pub struct ManifestLoadResult {
    pub manifest: Value,
    pub source: String, // "remote" | "cache" | "fallback"
    pub verified: bool,
    pub guidance: Option<String>,
}

/// Fetches, Ed25519-verifies, and caches `offline_manifest.json`.
#[derive(Clone)]
pub struct OfflineManifestManager {
    pub cache_dir: PathBuf,
    pub fallback_path: PathBuf,
    pub manifest_url: String,
    pub signature_url: String,
    pub public_key_b64: String,
    pub timeout: Duration,
    client: reqwest::Client,
}

impl Default for OfflineManifestManager {
    fn default() -> Self {
        Self::new(
            get_default_manifest_cache_dir(),
            get_default_offline_fallback_path(),
            MANIFEST_URL.to_string(),
            SIGNATURE_URL.to_string(),
            PUBLIC_KEY_B64.to_string(),
            Duration::from_secs(FETCH_TIMEOUT_SECONDS),
        )
    }
}

impl OfflineManifestManager {
    pub fn new(
        cache_dir: PathBuf,
        fallback_path: PathBuf,
        manifest_url: String,
        signature_url: String,
        public_key_b64: String,
        timeout: Duration,
    ) -> Self {
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .expect("valid OfflineManifestManager HTTP client");
        Self {
            cache_dir,
            fallback_path,
            manifest_url,
            signature_url,
            public_key_b64,
            timeout,
            client,
        }
    }

    pub fn cached_manifest_path(&self) -> PathBuf {
        self.cache_dir.join("offline_manifest.json")
    }

    pub fn cached_signature_path(&self) -> PathBuf {
        self.cache_dir.join("offline_manifest.json.sig")
    }

    fn write_verified_cache(&self, manifest_bytes: &[u8], signature_bytes: &[u8]) -> Result<()> {
        fs::create_dir_all(&self.cache_dir)?;
        let tmp_m = self.cache_dir.join("offline_manifest.json.tmp");
        let tmp_s = self.cache_dir.join("offline_manifest.json.sig.tmp");
        fs::write(&tmp_m, manifest_bytes)?;
        fs::write(&tmp_s, signature_bytes)?;
        fs::rename(&tmp_m, self.cached_manifest_path())?;
        fs::rename(&tmp_s, self.cached_signature_path())?;
        Ok(())
    }

    pub fn load_verified_cache(&self) -> Option<Value> {
        let m_bytes = fs::read(self.cached_manifest_path()).ok()?;
        let s_bytes = fs::read(self.cached_signature_path()).ok()?;
        if !verify_offline_manifest(&m_bytes, &s_bytes, &self.public_key_b64) {
            return None;
        }
        let val: Value = serde_json::from_slice(&m_bytes).ok()?;
        if val.is_object() {
            Some(val)
        } else {
            None
        }
    }

    pub fn load_verified_fallback(&self) -> Result<(Value, bool)> {
        let m_bytes = fs::read(&self.fallback_path).with_context(|| {
            format!(
                "Failed to read offline manifest fallback at {}",
                self.fallback_path.display()
            )
        })?;
        let val: Value = serde_json::from_slice(&m_bytes)?;
        if !val.is_object() {
            bail!(
                "Invalid offline manifest fallback in {}",
                self.fallback_path.display()
            );
        }
        let mut sig_os = self.fallback_path.as_os_str().to_os_string();
        sig_os.push(".sig");
        let sig_path = PathBuf::from(sig_os);
        if sig_path.is_file() {
            if let Ok(s_bytes) = fs::read(&sig_path) {
                if verify_offline_manifest(&m_bytes, &s_bytes, &self.public_key_b64) {
                    return Ok((val, true));
                }
            }
        }
        Ok((val, false))
    }

    /// Async fetch remote manifest & signature, verify Ed25519 before caching, else fallback.
    pub async fn afetch_and_verify(&self) -> Result<ManifestLoadResult> {
        async fn read_bounded(
            resp: reqwest::Response,
            max_bytes: usize,
            label: &str,
        ) -> Result<Vec<u8>> {
            if resp.content_length().unwrap_or(0) > max_bytes as u64 {
                bail!("Remote {label} exceeds {max_bytes} byte safety limit.");
            }
            let mut buf = Vec::new();
            let mut stream = resp.bytes_stream();
            while let Some(chunk_res) = stream.next().await {
                let chunk = chunk_res?;
                if buf
                    .len()
                    .checked_add(chunk.len())
                    .map(|n| n > max_bytes)
                    .unwrap_or(true)
                {
                    bail!("Remote {label} exceeded {max_bytes} byte safety cap.");
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(buf)
        }

        let fetch_res: Result<(Vec<u8>, Vec<u8>)> = async {
            let m_resp = self.client.get(&self.manifest_url).send().await?.error_for_status()?;
            let s_resp = self.client.get(&self.signature_url).send().await?.error_for_status()?;
            let m_bytes = read_bounded(m_resp, 5 * 1024 * 1024, "manifest").await?;
            let s_bytes = read_bounded(s_resp, 4096, "manifest signature").await?;
            Ok((m_bytes, s_bytes))
        }
        .await;

        match fetch_res {
            Ok((m_bytes, s_bytes)) => {
                if !verify_offline_manifest(&m_bytes, &s_bytes, &self.public_key_b64) {
                    return Err(ManifestVerificationError(
                        "Ed25519 signature verification failed for remote manifest.".to_string(),
                    )
                    .into());
                }
                let parsed: Value = serde_json::from_slice(&m_bytes).map_err(|_| {
                    ManifestVerificationError("Remote offline manifest is not valid JSON.".into())
                })?;
                if !parsed.is_object() {
                    return Err(ManifestVerificationError(
                        "Remote offline manifest is not a JSON object.".to_string(),
                    )
                    .into());
                }
                let _ = self.write_verified_cache(&m_bytes, &s_bytes);
                Ok(ManifestLoadResult {
                    manifest: parsed,
                    source: "remote".to_string(),
                    verified: true,
                    guidance: None,
                })
            }
            Err(_) => {
                if let Some(cached) = self.load_verified_cache() {
                    return Ok(ManifestLoadResult {
                        manifest: cached,
                        source: "cache".to_string(),
                        verified: true,
                        guidance: None,
                    });
                }
                let (fallback_data, fallback_verified) = self.load_verified_fallback()?;
                Ok(ManifestLoadResult {
                    manifest: fallback_data,
                    source: "fallback".to_string(),
                    verified: fallback_verified,
                    guidance: Some(NETWORK_RETRY_GUIDANCE.to_string()),
                })
            }
        }
    }

    pub fn normalize_tier_entry(tier_name: &str, entry: &Map<String, Value>) -> Map<String, Value> {
        let mut normalized = entry.clone();
        if !normalized.contains_key("context") {
            let mut ctx = 8192i64;
            if let Some(args) = normalized.get("server_args").and_then(|v| v.as_array()) {
                for pair in args.windows(2) {
                    if pair[0].as_str() == Some("-c") {
                        if let Some(n) = pair[1]
                            .as_str()
                            .and_then(|s| s.parse::<i64>().ok())
                            .or_else(|| pair[1].as_i64())
                        {
                            ctx = n;
                        }
                        break;
                    }
                }
            }
            normalized.insert("context".to_string(), Value::Number(ctx.into()));
        }
        if !normalized.contains_key("min_ram_gb") {
            let min_ram = match tier_name {
                "vram_32gb" => 64,
                "vram_16gb" | "vram_24gb" => 32,
                _ => 16,
            };
            normalized.insert("min_ram_gb".to_string(), Value::Number(min_ram.into()));
        }
        if !normalized.contains_key("quant") {
            let mut quant = "GGUF";
            if let Some(first_url) = normalized
                .get("urls")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
            {
                let fname = first_url.rsplit('/').next().unwrap_or("");
                for marker in &[
                    "Q2_K_XL", "Q3_K_M", "Q4_K_M", "Q4_K_XL", "Q5_K_M", "Q6_K_XL", "Q6_K", "Q8_0",
                    "IQ3_S",
                ] {
                    if fname.contains(marker) {
                        quant = marker;
                        break;
                    }
                }
            }
            normalized.insert("quant".to_string(), Value::String(quant.to_string()));
        }
        normalized
    }

    pub fn get_tier(&self, manifest: &Value, tier_name: &str) -> Option<Map<String, Value>> {
        let entry = manifest
            .get("tiers")
            .and_then(|t| t.get(tier_name))
            .and_then(|v| v.as_object())?;
        Some(Self::normalize_tier_entry(tier_name, entry))
    }

    pub fn select_tier_for_hardware(
        &self,
        manifest: &Value,
        hw_info: &HardwareInfo,
    ) -> Option<Map<String, Value>> {
        if !hw_info.builtin_offline_eligible {
            return None;
        }
        let tier_id = hw_info.recommended_offline_tier.as_deref()?;
        let mut tier_data = self.get_tier(manifest, tier_id)?;
        tier_data.insert("tier_id".to_string(), Value::String(tier_id.to_string()));
        Some(tier_data)
    }

    pub fn get_runtime_asset<'a>(&self, manifest: &'a Value, backend: &str) -> Option<&'a Map<String, Value>> {
        manifest
            .get("llama.cpp")
            .and_then(|m| m.get("assets"))
            .and_then(|a| a.get(backend))
            .and_then(|v| v.as_object())
    }
}

pub type ProgressCallback = Arc<dyn Fn(Value) + Send + Sync>;

/// Stream-download a file into staging, verify size & SHA-256, and promote atomically.
pub async fn download_and_verify_file(
    urls: &[String],
    dest_path: &Path,
    expected_sha256: &str,
    expected_size_bytes: Option<u64>,
    staging_dir: Option<&Path>,
    stage_label: &str,
    progress_cb: Option<&ProgressCallback>,
) -> Result<PathBuf> {
    if dest_path.is_file() && verify_file_sha256(dest_path, expected_sha256) {
        let actual_size = fs::metadata(dest_path)?.len();
        if expected_size_bytes.map(|s| s == actual_size).unwrap_or(true) {
            if let Some(cb) = progress_cb {
                cb(serde_json::json!({
                    "stage": stage_label,
                    "bytes_downloaded": actual_size,
                    "total_bytes": actual_size,
                    "percent": 100.0,
                    "cached": true
                }));
            }
            return Ok(dest_path.to_path_buf());
        }
    }

    let fname = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin");
    let clean_exp = expected_sha256.trim().to_lowercase();
    if clean_exp.is_empty() || clean_exp.starts_with('<') {
        return Err(ManifestVerificationError(format!(
            "Missing or placeholder SHA-256 checksum for {fname}"
        ))
        .into());
    }

    let stage_root = staging_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| get_app_data_dir().join("staging"));
    fs::create_dir_all(&stage_root)?;
    let unique_suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let part_path = stage_root.join(format!("{fname}.{unique_suffix}.part"));
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(120))
        .build()?;

    const MAX_DOWNLOAD_BYTES: u64 = 16 * 1024 * 1024 * 1024;
    let mut last_error: Option<anyhow::Error> = None;
    for url in urls {
        let attempt: Result<()> = async {
            let safe_url = crate::external_llm_manager::validate_outbound_url(url, false)?;
            crate::external_llm_manager::validate_outbound_host_ips(&safe_url, false)?;
            let resp = client.get(&safe_url).send().await?.error_for_status()?;
            let max_allowed = expected_size_bytes
                .unwrap_or(MAX_DOWNLOAD_BYTES)
                .min(MAX_DOWNLOAD_BYTES);
            if let Some(cl) = resp.content_length() {
                if cl > max_allowed {
                    bail!("Remote file {fname} exceeds allowed size ({cl} > {max_allowed} bytes)");
                }
            }
            let total = resp.content_length().or(expected_size_bytes).unwrap_or(0);
            let mut file = File::create(&part_path)?;
            let mut hasher = Sha256::new();
            let mut downloaded: u64 = 0;
            let mut stream = resp.bytes_stream();
            while let Some(chunk_res) = stream.next().await {
                let chunk = chunk_res?;
                let next_total = downloaded
                    .checked_add(chunk.len() as u64)
                    .ok_or_else(|| anyhow::anyhow!("Download size overflow for {fname}"))?;
                if next_total > max_allowed {
                    bail!("Downloaded stream for {fname} exceeded allowed size limit ({max_allowed} bytes)");
                }
                file.write_all(&chunk)?;
                hasher.update(&chunk);
                downloaded = next_total;
                if let Some(cb) = progress_cb {
                    let pct = if total > 0 {
                        ((downloaded as f64 / total as f64) * 1000.0).round() / 10.0
                    } else {
                        0.0
                    };
                    cb(serde_json::json!({
                        "stage": stage_label,
                        "bytes_downloaded": downloaded,
                        "total_bytes": total,
                        "percent": pct.min(100.0),
                        "url": safe_url
                    }));
                }
            }
            file.flush()?;
            drop(file);

            if let Some(exp_size) = expected_size_bytes {
                let actual = fs::metadata(&part_path)?.len();
                if actual != exp_size {
                    bail!("Downloaded size mismatch for {fname}: expected {exp_size}, got {actual}");
                }
            }

            let actual_hash = hex::encode(hasher.finalize());
            if actual_hash != clean_exp {
                return Err(ManifestVerificationError(format!(
                    "SHA-256 verification failed for {fname}"
                ))
                .into());
            }

            rename_or_copy_and_remove(&part_path, dest_path)?;
            Ok(())
        }
        .await;

        match attempt {
            Ok(()) => return Ok(dest_path.to_path_buf()),
            Err(e) => {
                let _ = fs::remove_file(&part_path);
                if e.downcast_ref::<ManifestVerificationError>().is_some() {
                    return Err(e);
                }
                last_error = Some(e);
            }
        }
    }

    bail!(
        "Failed to download {fname}: {}",
        last_error
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no URLs".to_string())
    )
}

fn flatten_extracted_runtime(extract_dir: &Path, runtime_dir: &Path) -> Result<()> {
    fs::create_dir_all(runtime_dir)?;
    let mut stack = vec![extract_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                if let Some(name) = path.file_name() {
                    fs::copy(&path, runtime_dir.join(name))?;
                }
            }
        }
    }
    Ok(())
}

/// Download, Zip-Slip validate, and SHA-256 verify `llama.cpp` runtimes + GGUF model.
pub async fn download_offline_assets(
    manifest: &Value,
    tier_id: &str,
    backend: &str,
    runtime_dir: &Path,
    models_dir: &Path,
    staging_dir: Option<&Path>,
    fallback_backend: Option<&str>,
    progress_cb: Option<&ProgressCallback>,
) -> Result<Value> {
    let mgr = OfflineManifestManager::default();
    let tier = mgr
        .get_tier(manifest, tier_id)
        .ok_or_else(|| anyhow::anyhow!("Unknown offline tier '{tier_id}'."))?;

    let mut backends_to_stage: Vec<String> = Vec::new();
    for candidate in [Some(backend), fallback_backend, Some("cpu")]
        .into_iter()
        .flatten()
    {
        if !backends_to_stage.iter().any(|b| b == candidate)
            && mgr.get_runtime_asset(manifest, candidate).is_some()
        {
            backends_to_stage.push(candidate.to_string());
        }
    }
    if backends_to_stage.is_empty() {
        bail!("No llama.cpp runtime asset found for backend '{backend}'.");
    }

    let mut runtime_archives: Vec<(String, String, Map<String, Value>)> = Vec::new();
    for b_name in &backends_to_stage {
        if let Some(asset) = mgr.get_runtime_asset(manifest, b_name) {
            if let Some(main_obj) = asset.get("main").and_then(|v| v.as_object()) {
                runtime_archives.push((b_name.clone(), "main".to_string(), main_obj.clone()));
                if let Some(cudart_obj) = asset.get("cudart").and_then(|v| v.as_object()) {
                    runtime_archives.push((
                        b_name.clone(),
                        "cudart".to_string(),
                        cudart_obj.clone(),
                    ));
                }
            } else {
                runtime_archives.push((b_name.clone(), b_name.clone(), asset.clone()));
            }
        }
    }

    let model_size = tier.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let runtime_size: u64 = runtime_archives
        .iter()
        .map(|(_, _, m)| m.get("size").and_then(|v| v.as_u64()).unwrap_or(0))
        .fold(0u64, u64::saturating_add);
    let (free_bytes, _) = query_disk_space(Some(models_dir));
    if free_bytes > 0 {
        let plan = calculate_upgrade_storage(
            model_size.saturating_add(runtime_size),
            0,
            DEFAULT_DOWNLOAD_BUFFER_BYTES,
            Some(free_bytes),
        );
        if plan.has_sufficient_space == Some(false) {
            bail!(
                "Insufficient disk space in {}. Need {:.1} GB free.",
                models_dir.display(),
                plan.peak_staging_storage_required_bytes as f64 / GIB_BYTES as f64
            );
        }
    }

    let stage_root = staging_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| get_app_data_dir().join("staging"));
    fs::create_dir_all(&stage_root)?;

    for (b_name, part_name, meta) in &runtime_archives {
        if b_name.contains("..") || b_name.contains('/') || b_name.contains('\\') {
            bail!("Invalid backend name '{b_name}'.");
        }
        let url = meta
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing URL for runtime {b_name}:{part_name}"))?;
        let sha = meta
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let size = meta.get("size").and_then(|v| v.as_u64());
        let zip_dest = stage_root.join(format!("llama-{b_name}-{part_name}.zip"));

        download_and_verify_file(
            &[url.to_string()],
            &zip_dest,
            sha,
            size,
            Some(&stage_root),
            &format!("runtime:{b_name}:{part_name}"),
            progress_cb,
        )
        .await?;

        let extract_tmp = stage_root.join(format!("extract-{b_name}-{part_name}"));
        if extract_tmp.exists() {
            let _ = fs::remove_dir_all(&extract_tmp);
        }
        safe_extract_zip(&zip_dest, &extract_tmp)?;
        flatten_extracted_runtime(&extract_tmp, runtime_dir)?;
        let _ = fs::remove_dir_all(&extract_tmp);
        let _ = fs::remove_file(&zip_dest);
    }

    let model_dest = models_dir.join("active_model.gguf");
    let model_urls: Vec<String> = tier
        .get("urls")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if model_urls.is_empty() {
        bail!("Tier '{tier_id}' has no download URLs.");
    }
    let model_sha = tier.get("sha256").and_then(|v| v.as_str()).unwrap_or("");

    download_and_verify_file(
        &model_urls,
        &model_dest,
        model_sha,
        if model_size > 0 { Some(model_size) } else { None },
        Some(&stage_root),
        &format!("model:{tier_id}"),
        progress_cb,
    )
    .await?;

    let exe_name = if cfg!(windows) {
        "llama-server.exe"
    } else {
        "llama-server"
    };
    let exe_path = runtime_dir.join(exe_name);
    Ok(serde_json::json!({
        "tier_id": tier_id,
        "backend": backends_to_stage[0],
        "staged_backends": backends_to_stage,
        "model": tier.get("model").and_then(|v| v.as_str()).unwrap_or(tier_id),
        "model_path": model_dest.to_string_lossy(),
        "model_sha256": model_sha,
        "exe_path": exe_path.to_string_lossy(),
        "size_bytes": model_size,
    }))
}
