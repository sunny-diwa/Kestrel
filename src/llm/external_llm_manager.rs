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
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_lowercase();
    if h == "localhost" || h == "::1" || h == "127.0.0.1" {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback(),
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().map(|v4| v4.is_loopback()).unwrap_or(false)
            }
        };
    }
    false
}

fn is_forbidden_ip(ip: std::net::IpAddr, allow_private_or_loopback: bool) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            if v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
                return true;
            }
            if !allow_private_or_loopback && (v4.is_private() || v4.is_loopback()) {
                return true;
            }
            false
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(std::net::IpAddr::V4(v4), allow_private_or_loopback);
            }
            let first = v6.segments()[0];
            let is_link_local = (first & 0xffc0) == 0xfe80;
            let is_ula = (first & 0xfe00) == 0xfc00;
            if is_link_local || v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            if !allow_private_or_loopback && (is_ula || v6.is_loopback()) {
                return true;
            }
            false
        }
    }
}

/// Validate an outbound HTTP(S) URL:
/// - Rejects non-HTTP(S) schemes (`file://`, `ftp://`, etc.), backslashes, zone IDs, and embedded userinfo (`user:pass@`).
/// - Rejects link-local / cloud metadata / unspecified addresses (including IPv4-mapped IPv6 `::ffff:169.254.169.254`).
/// - Requires `https://` for all non-loopback hosts so API keys/webhooks never travel in cleartext.
pub fn validate_outbound_url(raw_url: &str, allow_http_loopback: bool) -> Result<String> {
    let cleaned = raw_url.trim().trim_end_matches('/');
    if cleaned.is_empty() {
        bail!("URL must not be empty.");
    }
    if cleaned.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("URL contains invalid whitespace or control characters.");
    }
    let (scheme, rest) = cleaned
        .split_once("://")
        .ok_or_else(|| anyhow::anyhow!("URL must include http:// or https:// scheme."))?;
    let scheme_lower = scheme.to_lowercase();
    if scheme_lower != "https" && scheme_lower != "http" {
        bail!("Disallowed URL scheme '{scheme_lower}'; only http/https are allowed.");
    }
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    if authority.is_empty() {
        bail!("URL is missing host.");
    }
    if rest.starts_with('\\') || authority.contains('\\') {
        bail!("Backslash in URL authority is not allowed.");
    }
    if authority.contains('@') {
        bail!("Embedded URL credentials (user:pass@host) are not allowed.");
    }
    if authority.contains('%') {
        bail!("Percent-encoded characters or IPv6 zone IDs in URL host are not allowed.");
    }
    let parsed: http::Uri = cleaned
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid URL syntax: {e}"))?;
    let Some(parsed_auth) = parsed.authority() else {
        bail!("URL is missing a valid authority/host.");
    };
    let _ = parsed_auth.port_u16();
    let host_lower = parsed_auth.host().trim_start_matches('[').trim_end_matches(']').to_lowercase();
    if host_lower.is_empty() {
        bail!("URL host must not be empty.");
    }
    if host_lower == "0.0.0.0" || host_lower == "::" {
        bail!("Wildcard host '{host_lower}' is not allowed for outbound requests.");
    }
    if let Ok(ip) = host_lower.parse::<std::net::IpAddr>() {
        if is_forbidden_ip(ip, allow_http_loopback) {
            bail!("Blocked disallowed/link-local/private/unspecified IP address: {ip}");
        }
    }
    if scheme_lower == "http" && !(allow_http_loopback && is_loopback_host(&host_lower)) {
        bail!("Refusing cleartext http:// to non-loopback host '{host_lower}'; use https://.");
    }
    Ok(cleaned.to_string())
}

/// Resolve hostname via OS DNS (when not already an IP literal) and reject forbidden target IPs.
/// Intended to blunt DNS-rebinding SSRF before sending webhooks or remote requests.
pub fn validate_outbound_host_ips(raw_url: &str, allow_private_or_loopback: bool) -> Result<()> {
    use std::net::ToSocketAddrs;
    let uri: http::Uri = raw_url
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid URL syntax: {e}"))?;
    let Some(auth) = uri.authority() else {
        bail!("URL is missing authority.");
    };
    let host = auth.host().trim_start_matches('[').trim_end_matches(']');
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    let port = auth
        .port_u16()
        .unwrap_or_else(|| if uri.scheme_str() == Some("http") { 80 } else { 443 });
    if let Ok(addrs) = (host, port).to_socket_addrs() {
        for addr in addrs {
            if is_forbidden_ip(addr.ip(), allow_private_or_loopback) {
                bail!(
                    "Host '{host}' resolves to forbidden IP address {}; refusing outbound request.",
                    addr.ip()
                );
            }
        }
    }
    Ok(())
}

pub fn normalize_base_url(base_url: &str) -> Result<String> {
    validate_outbound_url(base_url, true)
}

fn is_url_loopback(url: &str) -> bool {
    url.parse::<http::Uri>()
        .ok()
        .and_then(|u| u.host().map(is_loopback_host))
        .unwrap_or(false)
}

fn build_auth_headers(base_url: &str, api_key: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let token = api_key
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if is_url_loopback(base_url) {
                get_api_key("external_local")
            } else {
                None
            }
        })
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
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("valid ExternalLLMManager HTTP client");
        Self { timeout, client }
    }

    pub async fn alist_models(&self, base_url: &str, api_key: Option<&str>) -> Result<Vec<String>> {
        let normalized = normalize_base_url(base_url)?;
        validate_outbound_host_ips(&normalized, is_url_loopback(&normalized))?;
        let headers = build_auth_headers(&normalized, api_key);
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
        if validate_outbound_host_ips(&normalized, is_url_loopback(&normalized)).is_err() {
            return false;
        }
        let headers = build_auth_headers(&normalized, api_key);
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
