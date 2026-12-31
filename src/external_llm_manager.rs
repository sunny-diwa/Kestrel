//! Client manager for user-managed external local LLM servers (Ollama, LM Studio, LocalAI).

use std::time::Duration;

use anyhow::{bail, Result};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde_json::Value;

use crate::credentials::get_api_key;

pub const DEFAULT_EXTERNAL_ENDPOINTS: &[(&str, &str)] = &[
    ("ollama", "http://localhost:11434/v1"),
    ("lm_studio", "http://localhost:1234/v1"),
    ("localai", "http://localhost:8080/v1"),
];

pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']').to_lowercase();
    if h == "localhost" || h == "::1" || h == "127.0.0.1" {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    false
}

/// Validate an outbound HTTP(S) URL:
/// - Rejects non-HTTP(S) schemes (`file://`, `ftp://`, etc.) and embedded userinfo (`user:pass@`).
/// - Rejects link-local / cloud metadata addresses (`169.254.0.0/16`, `fe80::/10`, `0.0.0.0`).
/// - Requires `https://` for all non-loopback hosts so API keys/webhooks never travel in cleartext.
pub fn validate_outbound_url(raw_url: &str, allow_http_loopback: bool) -> Result<String> {
    let cleaned = raw_url.trim().trim_end_matches('/');
    if cleaned.is_empty() {
        bail!("URL must not be empty.");
    }
    let (scheme, rest) = cleaned
        .split_once("://")
        .ok_or_else(|| anyhow::anyhow!("URL must include http:// or https:// scheme."))?;
    let scheme_lower = scheme.to_lowercase();
    if scheme_lower != "https" && scheme_lower != "http" {
        bail!("Disallowed URL scheme '{scheme_lower}'; only http/https are allowed.");
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        bail!("URL is missing host.");
    }
    if authority.contains('@') {
        bail!("Embedded URL credentials (user:pass@host) are not allowed.");
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host_lower = host.trim().to_lowercase();
    if host_lower.is_empty() {
        bail!("URL host must not be empty.");
    }
    if host_lower == "0.0.0.0" || host_lower == "::" {
        bail!("Wildcard host '{host_lower}' is not allowed for outbound requests.");
    }
    if let Ok(ip) = host_lower.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) if v4.is_link_local() || v4.is_unspecified() => {
                bail!("Blocked link-local/metadata/unspecified IPv4 address: {v4}");
            }
            std::net::IpAddr::V6(v6) => {
                let first = v6.segments()[0];
                if (first & 0xffc0) == 0xfe80 || v6.is_unspecified() {
                    bail!("Blocked link-local/unspecified IPv6 address: {v6}");
                }
            }
            _ => {}
        }
    }
    if scheme_lower == "http" && !(allow_http_loopback && is_loopback_host(&host_lower)) {
        bail!("Refusing cleartext http:// to non-loopback host '{host_lower}'; use https://.");
    }
    Ok(cleaned.to_string())
}

pub fn normalize_base_url(base_url: &str) -> Result<String> {
    validate_outbound_url(base_url, true)
}

fn build_auth_headers(api_key: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let token = api_key
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| get_api_key("external_local"))
        .unwrap_or_default();
    if !token.is_empty() {
        if let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}")) {
            headers.insert(AUTHORIZATION, val);
        }
    }
    headers
}

pub fn extract_model_ids(payload: &Value) -> Vec<String> {
    if let Some(arr) = payload.get("data").and_then(|v| v.as_array()) {
        return arr
            .iter()
            .filter_map(|item| item.get("id").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .collect();
    }
    if let Some(arr) = payload.get("models").and_then(|v| v.as_array()) {
        return arr
            .iter()
            .filter_map(|item| {
                item.get("id")
                    .or_else(|| item.get("name"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .collect();
    }
    Vec::new()
}

/// Probes and queries OpenAI-compatible local inference servers.
#[derive(Clone)]
pub struct ExternalLLMManager {
    pub timeout: Duration,
    client: reqwest::Client,
}

impl Default for ExternalLLMManager {
    fn default() -> Self {
        Self::new(Duration::from_secs(4))
    }
}

impl ExternalLLMManager {
    pub fn new(timeout: Duration) -> Self {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { timeout, client }
    }

    pub async fn alist_models(&self, base_url: &str, api_key: Option<&str>) -> Result<Vec<String>> {
        let normalized = normalize_base_url(base_url)?;
        let headers = build_auth_headers(api_key);
        let resp = self
            .client
            .get(format!("{normalized}/models"))
            .headers(headers)
            .send()
            .await?
            .error_for_status()?;
        let payload: Value = resp.json().await?;
        Ok(extract_model_ids(&payload))
    }

    pub async fn acheck_health(&self, base_url: &str, api_key: Option<&str>) -> bool {
        let Ok(normalized) = normalize_base_url(base_url) else {
            return false;
        };
        let headers = build_auth_headers(api_key);
        self.client
            .get(format!("{normalized}/models"))
            .headers(headers)
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }

    /// Probe Ollama, LM Studio, and LocalAI endpoints concurrently for running instances.
    pub async fn adetect_running_servers(&self) -> Vec<Value> {
        let futures = DEFAULT_EXTERNAL_ENDPOINTS.iter().map(|(server_type, endpoint)| {
            let mgr = self.clone();
            async move {
                mgr.alist_models(endpoint, None).await.ok().map(|models| {
                    serde_json::json!({
                        "type": server_type,
                        "base_url": endpoint,
                        "models": models,
                    })
                })
            }
        });

        let results = futures_util::future::join_all(futures).await;
        results.into_iter().flatten().collect()
    }
}
