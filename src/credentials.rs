//! Credential Manager integration under `FixAI/APIKey/<provider>`.
//!
//! Uses native Windows Credential Manager on Windows, macOS Keychain on macOS,
//! Freedesktop Secret Service (`secret-tool` over stdin, zero libdbus build dep) on Linux
//! with automatic fallback to an in-memory store for headless/container environments.

#[cfg(not(any(windows, target_os = "macos")))]
use std::collections::HashMap;
#[cfg(not(any(windows, target_os = "macos")))]
use std::sync::{Mutex, OnceLock};

use anyhow::{bail, Result};

pub const CREDENTIAL_PREFIX: &str = "FixAI/APIKey/";
pub const CREDENTIAL_USERNAME: &str = "FixAI";

fn normalize_provider(provider: &str) -> Result<String> {
    let cleaned = provider.trim().to_lowercase();
    if cleaned.is_empty() {
        bail!("Provider name must be a non-empty string.");
    }
    if cleaned
        .chars()
        .any(|c| c.is_control() || c == '/' || c == '\\' || c.is_whitespace())
    {
        bail!("Provider name contains invalid characters.");
    }
    Ok(cleaned)
}

/// Return the canonical credential target name for a provider.
pub fn get_credential_target(provider: &str) -> Result<String> {
    Ok(format!("{CREDENTIAL_PREFIX}{}", normalize_provider(provider)?))
}

#[cfg(any(windows, target_os = "macos"))]
fn backend_write(target: &str, secret: &str) -> Result<()> {
    let entry = keyring::Entry::new(target, CREDENTIAL_USERNAME)?;
    entry.set_password(secret)?;
    Ok(())
}

#[cfg(any(windows, target_os = "macos"))]
fn backend_get(target: &str) -> Option<String> {
    let entry = keyring::Entry::new(target, CREDENTIAL_USERNAME).ok()?;
    let secret = entry.get_password().ok()?;
    let trimmed = secret.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn backend_delete(target: &str) -> bool {
    match keyring::Entry::new(target, CREDENTIAL_USERNAME) {
        Ok(entry) => entry.delete_credential().is_ok(),
        Err(_) => false,
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn fallback_store() -> &'static Mutex<HashMap<String, String>> {
    static STORE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(target_os = "linux")]
fn secret_tool_write(target: &str, secret: &str) -> bool {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let label = format!("FixAI ({target})");
    let Ok(mut child) = Command::new("secret-tool")
        .args([
            "store",
            "--label",
            &label,
            "service",
            CREDENTIAL_USERNAME,
            "target",
            target,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(secret.as_bytes()).is_err() {
            let _ = child.kill();
            return false;
        }
    }
    child.wait().map(|s| s.success()).unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn secret_tool_get(target: &str) -> Option<String> {
    use std::process::{Command, Stdio};
    let output = Command::new("secret-tool")
        .args(["lookup", "service", CREDENTIAL_USERNAME, "target", target])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

#[cfg(target_os = "linux")]
fn secret_tool_delete(target: &str) -> bool {
    use std::process::{Command, Stdio};
    Command::new("secret-tool")
        .args(["clear", "service", CREDENTIAL_USERNAME, "target", target])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn backend_write(target: &str, secret: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        if secret_tool_write(target, secret) {
            return Ok(());
        }
    }
    tracing::warn!("OS keyring unavailable on this platform; storing credential for '{target}' in volatile in-memory store.");
    let mut guard = fallback_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.insert(target.to_string(), secret.to_string());
    Ok(())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn backend_get(target: &str) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Some(val) = secret_tool_get(target) {
            return Some(val);
        }
    }
    let guard = fallback_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let val = guard.get(target)?.trim().to_string();
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn backend_delete(target: &str) -> bool {
    let mut deleted = false;
    #[cfg(target_os = "linux")]
    {
        deleted |= secret_tool_delete(target);
    }
    let mut guard = fallback_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    deleted |= guard.remove(target).is_some();
    deleted
}

/// Store an API key or bearer token in the OS Credential Manager.
pub fn write_api_key(provider: &str, api_key: &str) -> Result<()> {
    let cleaned_key = api_key.trim();
    if cleaned_key.is_empty() {
        bail!("API key must not be empty.");
    }
    let target = get_credential_target(provider)?;
    backend_write(&target, cleaned_key)
}

/// Retrieve an API key on demand.
pub fn get_api_key(provider: &str) -> Option<String> {
    let target = get_credential_target(provider).ok()?;
    backend_get(&target)
}

/// Delete an API key. Returns `true` if a credential was removed.
pub fn delete_api_key(provider: &str) -> bool {
    match get_credential_target(provider) {
        Ok(target) => backend_delete(&target),
        Err(_) => false,
    }
}

/// Return `true` if a non-empty credential exists for the given provider.
pub fn has_api_key(provider: &str) -> bool {
    get_api_key(provider).is_some()
}

/// Return a masked representation preserving at most the last 4 characters on secrets > 6 chars.
pub fn mask_secret(secret: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 6 {
        return "•".repeat(chars.len());
    }
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{}{}", "•".repeat(22), tail)
}

/// Return a masked representation of a stored key without exposing plaintext.
pub fn get_masked_key(provider: &str) -> Option<String> {
    let secret = get_api_key(provider)?;
    Some(mask_secret(&secret))
}
