//! Credential Manager integration under `FixAI/APIKey/<provider>`.
//!
//! Uses native Windows Credential Manager on Windows, macOS Keychain on macOS,
//! and an in-memory fallback store on Linux / headless test environments.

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

#[cfg(not(any(windows, target_os = "macos")))]
fn backend_write(target: &str, secret: &str) -> Result<()> {
    let mut guard = fallback_store().lock().expect("credential store lock");
    guard.insert(target.to_string(), secret.to_string());
    Ok(())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn backend_get(target: &str) -> Option<String> {
    let guard = fallback_store().lock().expect("credential store lock");
    let val = guard.get(target)?.trim().to_string();
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn backend_delete(target: &str) -> bool {
    let mut guard = fallback_store().lock().expect("credential store lock");
    guard.remove(target).is_some()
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

/// Return a masked representation preserving at most the last 4 characters.
pub fn mask_secret(secret: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 4 {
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
