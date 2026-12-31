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

pub fn normalize_base_url(base_url: &str) -> Result<String> {
    let cleaned = base_url.trim().trim_end_matches('/');
    if cleaned.is_empty() {
        bail!("External local base_url must not be empty.");
    }
    Ok(cleaned.to_string())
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
