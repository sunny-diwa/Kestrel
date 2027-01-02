//! Dynamic cloud model catalog manager backed by `https://models.dev/api.json`.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
use serde_json::{Map, Value};
use tokio::task::JoinHandle;

use crate::db::get_app_data_dir;

pub const MODELS_DEV_URL: &str = "https://models.dev/api.json";
pub const CACHE_TTL_SECONDS: u64 = 24 * 60 * 60;
pub const FETCH_TIMEOUT_SECONDS: u64 = 4;

pub const SUPPORTED_CLOUD_PROVIDERS: &[&str] = &[
    "google",
    "openai",
    "anthropic",
    "groq",
    "deepseek",
    "openrouter",
    "mistral",
];

const NON_TEXT_MODEL_KEYWORDS: &[&str] = &[
    "embedding",
    "tts",
    "whisper",
    "transcribe",
    "prompt-guard",
    "nano-banana",
    "lyria",
    "-image",
    "deep-research",
    "live-preview",
];

pub const GROQ_BASE_URL: &str = "https://api.groq.com/openai/v1";
pub const GROQ_DEFAULT_MODEL: &str = "openai/gpt-oss-120b";
pub const NVIDIA_BASE_URL: &str = "https://integrate.api.nvidia.com/v1";

/// Curated Groq models ported from the user's `terminal` project: (id, label, context_window).
pub const GROQ_MODELS: &[(&str, &str, u32)] = &[
    (
        "openai/gpt-oss-120b",
        "Groq: GPT-OSS 120B (Recommended / Deep Reasoning)",
        131_072,
    ),
    (
        "openai/gpt-oss-20b",
        "Groq: GPT-OSS 20B (Ultra Fast)",
        131_072,
    ),
    (
        "qwen/qwen3.8-27b",
        "Groq: Qwen 3.8 27B (High Precision)",
        131_072,
    ),
    (
        "allam-2-7b",
        "Groq: Allam 2 7B (High Volume / 7K RPD)",
        32_768,
    ),
];

pub fn default_provider_base_url(provider_id: &str) -> Option<&'static str> {
    match provider_id {
        "openai" => Some("https://api.openai.com/v1"),
        "groq" => Some(GROQ_BASE_URL),
        "deepseek" => Some("https://api.deepseek.com"),
        "openrouter" => Some("https://openrouter.ai/api/v1"),
        "mistral" => Some("https://api.mistral.ai/v1"),
        "nvidia" => Some(NVIDIA_BASE_URL),
        _ => None,
    }
}

fn npm_to_binding(npm_pkg: &str) -> Option<&'static str> {
    match npm_pkg {
        "@ai-sdk/google" => Some("google"),
        "@ai-sdk/anthropic" => Some("anthropic"),
        "@ai-sdk/openai"
        | "@ai-sdk/groq"
        | "@ai-sdk/deepseek"
        | "@openrouter/ai-sdk-provider"
        | "@ai-sdk/mistral"
        | "@ai-sdk/openai-compatible" => Some("openai_compatible"),
        _ => None,
    }
}

/// Return `true` if a `models.dev` entry is a text-generation chat model.
pub fn is_text_generation_model(model_id: &str, model_meta: &Value) -> bool {
    let Some(obj) = model_meta.as_object() else {
        return false;
    };
    let mid = obj
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or(model_id)
        .to_lowercase();
    if NON_TEXT_MODEL_KEYWORDS.iter().any(|kw| mid.contains(kw)) {
        return false;
    }
    let family = obj
        .get("family")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    if NON_TEXT_MODEL_KEYWORDS.iter().any(|kw| family.contains(kw)) {
        return false;
    }
    if obj.get("tool_call").and_then(|v| v.as_bool()) == Some(false) {
        return false;
    }
    if let Some(modalities) = obj.get("modalities").and_then(|v| v.as_object()) {
        if let Some(inputs) = modalities.get("input").and_then(|v| v.as_array()) {
            if !inputs.iter().any(|x| x.as_str() == Some("text")) {
                return false;
            }
        }
        if let Some(outputs) = modalities.get("output").and_then(|v| v.as_array()) {
            if !outputs.iter().any(|x| x.as_str() == Some("text")) {
                return false;
            }
        }
    }
    true
}

/// Return a shallow copy of the catalog keeping only text-generation chat models.
pub fn filter_text_catalog(catalog: &Value) -> Value {
    let Some(map) = catalog.as_object() else {
        return Value::Object(Map::new());
    };
    let mut filtered = Map::new();
    for (pid, pdata) in map {
        let Some(pobj) = pdata.as_object() else {
            continue;
        };
        let mut p_copy = pobj.clone();
        if let Some(models) = pobj.get("models").and_then(|v| v.as_object()) {
            let mut kept = Map::new();
            for (mid, meta) in models {
                if is_text_generation_model(mid, meta) {
                    kept.insert(mid.clone(), meta.clone());
                }
            }
            p_copy.insert("models".to_string(), Value::Object(kept));
        }
        filtered.insert(pid.clone(), Value::Object(p_copy));
    }
    Value::Object(filtered)
}

pub fn is_supported_cloud_provider(provider_id: &str, entry: &Value) -> bool {
    let Some(obj) = entry.as_object() else {
        return false;
    };
    let pid = provider_id.trim().to_lowercase();
    let Some(models) = obj.get("models").and_then(|v| v.as_object()) else {
        return false;
    };
    if !models
        .iter()
        .any(|(mid, meta)| is_text_generation_model(mid, meta))
    {
        return false;
    }
    if SUPPORTED_CLOUD_PROVIDERS.contains(&pid.as_str()) {
        return true;
    }
    let npm_pkg = obj.get("npm").and_then(|v| v.as_str()).unwrap_or("").trim();
    if npm_to_binding(npm_pkg).is_none() {
        return false;
    }
    let api_url = obj
        .get("api")
        .and_then(|v| v.as_str())
        .or_else(|| default_provider_base_url(&pid))
        .unwrap_or("")
        .trim();
    !api_url.is_empty() && !api_url.contains("${") && api_url.starts_with("https://")
}

pub fn resolve_binding(provider_id: &str, provider_entry: &Map<String, Value>) -> &'static str {
    let npm_pkg = provider_entry
        .get("npm")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if let Some(binding) = npm_to_binding(npm_pkg) {
        return binding;
    }
    match provider_id.trim().to_lowercase().as_str() {
        "google" => "google",
        "anthropic" => "anthropic",
        _ => "openai_compatible",
    }
}

pub fn get_default_cache_path() -> PathBuf {
    get_app_data_dir().join("models.dev.json")
}

pub fn get_default_fallback_path() -> PathBuf {
    PathBuf::from("config").join("models.dev.fallback.json")
}

#[derive(Debug, Clone)]
pub struct CatalogLoadResult {
    pub catalog: Value,
    pub source: String, // "remote" | "cache" | "fallback"
}

/// Fetches, atomically caches, and resolves cloud providers/models from `models.dev`.
pub struct ModelsDevManager {
    pub cache_path: PathBuf,
    pub fallback_path: PathBuf,
    pub api_url: String,
    pub cache_ttl: Duration,
    pub fetch_timeout: Duration,
    client: reqwest::Client,
    refresh_handle: Option<JoinHandle<()>>,
}

impl Default for ModelsDevManager {
    fn default() -> Self {
        Self::new(
            get_default_cache_path(),
            get_default_fallback_path(),
            MODELS_DEV_URL.to_string(),
            Duration::from_secs(CACHE_TTL_SECONDS),
            Duration::from_secs(FETCH_TIMEOUT_SECONDS),
        )
    }
}

impl ModelsDevManager {
    pub fn new(
        cache_path: PathBuf,
        fallback_path: PathBuf,
        api_url: String,
        cache_ttl: Duration,
        fetch_timeout: Duration,
    ) -> Self {
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(fetch_timeout)
            .build()
            .expect("valid ModelsDevManager HTTP client");
        Self {
            cache_path,
            fallback_path,
            api_url,
            cache_ttl,
            fetch_timeout,
            client,
            refresh_handle: None,
        }
    }

    pub fn start_background_refresh(&mut self, interval: Option<Duration>) {
        self.stop_background_refresh();
        let period = interval.unwrap_or(self.cache_ttl).max(Duration::from_secs(60));
        let cache_path = self.cache_path.clone();
        let fallback_path = self.fallback_path.clone();
        let api_url = self.api_url.clone();
        let cache_ttl = self.cache_ttl;
        let fetch_timeout = self.fetch_timeout;
        let client = Arc::new(self.client.clone());

        self.refresh_handle = Some(tokio::spawn(async move {
            let mgr = Self {
                cache_path,
                fallback_path,
                api_url,
                cache_ttl,
                fetch_timeout,
                client: (*client).clone(),
                refresh_handle: None,
            };
            let _ = mgr.aget_catalog(true).await;
            loop {
                tokio::time::sleep(period).await;
                let _ = mgr.aget_catalog(true).await;
            }
        }));
    }

    pub fn stop_background_refresh(&mut self) {
        if let Some(handle) = self.refresh_handle.take() {
            handle.abort();
        }
    }

    pub fn is_cache_fresh(&self) -> bool {
        let Ok(meta) = fs::metadata(&self.cache_path) else {
            return false;
        };
        let Ok(modified) = meta.modified() else {
            return false;
        };
        let Ok(elapsed) = SystemTime::now().duration_since(modified) else {
            return false;
        };
        elapsed < self.cache_ttl
    }

    fn write_cache_atomic(&self, catalog: &Value) -> Result<()> {
        if let Some(parent) = self.cache_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_path = self.cache_path.with_extension("json.tmp");
        let payload = serde_json::to_string_pretty(catalog)?;
        fs::write(&tmp_path, payload)?;
        fs::rename(&tmp_path, &self.cache_path)?;
        Ok(())
    }

    pub fn load_cache(&self) -> Option<Value> {
        let raw = fs::read_to_string(&self.cache_path).ok()?;
        let val: Value = serde_json::from_str(&raw).ok()?;
        if val.is_object() {
            Some(val)
        } else {
            None
        }
    }

    pub fn load_fallback(&self) -> Result<Value> {
        let raw = fs::read_to_string(&self.fallback_path).with_context(|| {
            format!(
                "Failed to read models.dev fallback catalog at {}",
                self.fallback_path.display()
            )
        })?;
        let val: Value = serde_json::from_str(&raw)?;
        if !val.is_object() {
            bail!(
                "Invalid models.dev fallback catalog in {}",
                self.fallback_path.display()
            );
        }
        Ok(val)
    }

    pub async fn afetch_remote(&self) -> Option<Value> {
        use futures_util::StreamExt;
        const MAX_CATALOG_BYTES: usize = 15 * 1024 * 1024;
        let resp = self.client.get(&self.api_url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        if resp.content_length().unwrap_or(0) > MAX_CATALOG_BYTES as u64 {
            return None;
        }
        let mut buf = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.ok()?;
            if buf.len().checked_add(chunk.len())? > MAX_CATALOG_BYTES {
                return None;
            }
            buf.extend_from_slice(&chunk);
        }
        let val: Value = serde_json::from_slice(&buf).ok()?;
        if val.as_object().map(|m| !m.is_empty()).unwrap_or(false) {
            Some(val)
        } else {
            None
        }
    }

    pub async fn aget_catalog(&self, force_refresh: bool) -> Result<CatalogLoadResult> {
        if !force_refresh && self.is_cache_fresh() {
            if let Some(cached) = self.load_cache() {
                return Ok(CatalogLoadResult {
                    catalog: cached,
                    source: "cache".to_string(),
                });
            }
        }

        if let Some(remote) = self.afetch_remote().await {
            let _ = self.write_cache_atomic(&remote);
            return Ok(CatalogLoadResult {
                catalog: remote,
                source: "remote".to_string(),
            });
        }

        if let Some(cached) = self.load_cache() {
            return Ok(CatalogLoadResult {
                catalog: cached,
                source: "cache".to_string(),
            });
        }

        Ok(CatalogLoadResult {
            catalog: self.load_fallback()?,
            source: "fallback".to_string(),
        })
    }

    pub fn get_provider_config(&self, provider_id: &str, catalog: &Value) -> Option<Value> {
        let pid = provider_id.trim().to_lowercase();
        let entry = catalog.get(&pid)?.as_object()?;
        let base_url = entry
            .get("api")
            .and_then(|v| v.as_str())
            .or_else(|| default_provider_base_url(&pid));
        let models = entry.get("models").cloned().unwrap_or(Value::Object(Map::new()));
        Some(serde_json::json!({
            "id": pid,
            "name": entry.get("name").and_then(|v| v.as_str()).unwrap_or(&pid),
            "npm": entry.get("npm").and_then(|v| v.as_str()).unwrap_or(""),
            "langchain_binding": resolve_binding(&pid, entry),
            "base_url": base_url,
            "models": models,
        }))
    }

    pub fn list_providers(&self, catalog: &Value, supported_only: bool) -> Vec<Value> {
        let Some(map) = catalog.as_object() else {
            return Vec::new();
        };

        let provider_ids: Vec<String> = if supported_only {
            let mut curated: Vec<String> = SUPPORTED_CLOUD_PROVIDERS
                .iter()
                .filter(|pid| map.contains_key(**pid))
                .map(|s| s.to_string())
                .collect();
            let mut extra: Vec<String> = map
                .iter()
                .filter(|(pid, entry)| {
                    !SUPPORTED_CLOUD_PROVIDERS.contains(&pid.as_str())
                        && is_supported_cloud_provider(pid, entry)
                })
                .map(|(pid, _)| pid.clone())
                .collect();
            extra.sort_by_key(|pid| {
                map.get(pid)
                    .and_then(|e| e.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(pid)
                    .to_lowercase()
            });
            curated.extend(extra);
            curated
        } else {
            map.keys().cloned().collect()
        };

        let mut providers = Vec::new();
        for pid in provider_ids {
            if let Some(cfg) = self.get_provider_config(&pid, catalog) {
                let model_count = cfg
                    .get("models")
                    .and_then(|m| m.as_object())
                    .map(|m| m.len())
                    .unwrap_or(0);
                providers.push(serde_json::json!({
                    "id": cfg["id"],
                    "name": cfg["name"],
                    "langchain_binding": cfg["langchain_binding"],
                    "base_url": cfg["base_url"],
                    "model_count": model_count,
                }));
            }
        }
        providers
    }
}
