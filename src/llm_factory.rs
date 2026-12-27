//! Unified native HTTP LLM client and 1-token smoke tests across Cloud, External Local, and Offline modes.
//!
//! Eliminates Python LangChain/Pydantic wrappers entirely by speaking directly to:
//! - OpenAI-compatible `/chat/completions` (OpenAI, Groq, DeepSeek, OpenRouter, Mistral, Ollama, LM Studio, LocalAI, llama.cpp)
//! - Google Gemini `generateContent` REST API
//! - Anthropic Messages API (`/v1/messages`)
//! - Tavily `/search` REST API

use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::credentials::get_api_key;
use crate::external_llm_manager::normalize_base_url;
use crate::models_dev_manager::{default_provider_base_url, ModelsDevManager};

/// Result of running a 1-token connectivity/auth smoke test.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmokeTestResult {
    pub ok: bool,
    pub latency_ms: f64,
    #[serde(default)]
    pub response_preview: String,
    #[serde(default)]
    pub error: Option<String>,
}

/// Abstract chat completion interface allowing real HTTP providers and deterministic mocks.
#[async_trait]
pub trait ChatClient: Send + Sync {
    async fn complete_text(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        max_tokens: Option<u32>,
    ) -> Result<String>;

    async fn complete_json(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        schema_hint: &str,
    ) -> Result<String> {
        let sys = format!(
            "{system_prompt}\n\nRespond strictly with a single valid JSON object matching this schema (no markdown fences, no prose):\n{schema_hint}"
        );
        self.complete_text(&sys, user_prompt, None).await
    }

    fn is_builtin_offline(&self) -> bool {
        false
    }
}

/// Helper to invoke structured JSON output and deserialize into `T`.
pub async fn invoke_structured_json<T: DeserializeOwned>(
    client: &dyn ChatClient,
    system_prompt: &str,
    user_prompt: &str,
    schema_hint: &str,
) -> Result<T> {
    let raw = client
        .complete_json(system_prompt, user_prompt, schema_hint)
        .await?;
    let cleaned = extract_json_payload(&raw);
    serde_json::from_str::<T>(&cleaned)
        .with_context(|| format!("Failed to parse structured JSON response: {cleaned}"))
}

pub fn extract_json_payload(raw_text: &str) -> String {
    let mut text = raw_text.trim().to_string();
    if text.starts_with("```") {
        let mut lines: Vec<&str> = text.lines().collect();
        if !lines.is_empty() && lines[0].starts_with("```") {
            lines.remove(0);
        }
        if !lines.is_empty() && lines[lines.len() - 1].trim() == "```" {
            lines.pop();
        }
        text = lines.join("\n").trim().to_string();
    }
    if let (Some(start), Some(end)) = (text.find('{'), text.rfind('}')) {
        if end > start {
            return text[start..=end].to_string();
        }
    }
    text
}

pub fn resolve_cloud_provider_settings(
    provider_id: &str,
    model_name: &str,
    base_url: &str,
) -> (String, String) {
    let mut pid = provider_id.trim().to_lowercase();
    if pid.is_empty() {
        let lower_model = model_name.to_lowercase();
        if lower_model.contains("gemini") {
            pid = "google".to_string();
        } else if lower_model.contains("claude") {
            pid = "anthropic".to_string();
        } else {
            pid = "openai".to_string();
        }
    }

    let mut resolved_url = base_url.trim().to_string();
    if resolved_url.is_empty() && pid != "google" && pid != "anthropic" {
        if let Some(default_url) = default_provider_base_url(&pid) {
            resolved_url = default_url.to_string();
        } else {
            let mgr = ModelsDevManager::default();
            if let Some(catalog) = mgr.load_cache().or_else(|| mgr.load_fallback().ok()) {
                if let Some(cfg) = mgr.get_provider_config(&pid, &catalog) {
                    if let Some(url) = cfg.get("base_url").and_then(|v| v.as_str()) {
                        resolved_url = url.to_string();
                    }
                }
            }
        }
    }

    (pid, resolved_url)
}

fn supports_reasoning(model_name: &str) -> bool {
    let lower = model_name.trim().to_lowercase();
    [
        "o1",
        "o3",
        "o4",
        "gpt-5",
        "gpt-oss",
        "gemini-2.5",
        "gemini-3",
        "gemini-4",
        "claude-3-7",
        "claude-4",
        "claude-sonnet-4",
        "claude-opus-4",
        "claude-haiku-4",
        "deepseek-reasoner",
        "deepseek-r1",
        "qwq",
    ]
    .iter()
    .any(|tok| lower.contains(tok))
}

#[derive(Debug, Clone)]
pub enum ProviderKind {
    Google,
    Anthropic,
    OpenAICompatible { base_url: String },
}

/// Concrete pooled HTTP LLM client.
pub struct HttpChatClient {
    pub kind: ProviderKind,
    pub model_name: String,
    pub api_key: String,
    pub temperature: f64,
    pub builtin_offline: bool,
    pub thinking_enabled: bool,
    client: reqwest::Client,
}

impl HttpChatClient {
    pub fn from_mode(
        execution_mode: &str,
        model_name: &str,
        provider_id: &str,
        api_key: &str,
        base_url: &str,
        port: Option<u16>,
        temperature: f64,
    ) -> Result<Self> {
        let mode = execution_mode.trim().to_lowercase();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()?;

        match mode.as_str() {
            "cloud" => {
                let (pid, resolved_url) =
                    resolve_cloud_provider_settings(provider_id, model_name, base_url);
                let resolved_key = if !api_key.trim().is_empty() {
                    api_key.trim().to_string()
                } else {
                    get_api_key(&pid).unwrap_or_default()
                };
                if resolved_key.is_empty() {
                    bail!("Missing API key for cloud provider '{pid}'.");
                }
                let kind = match pid.as_str() {
                    "google" => ProviderKind::Google,
                    "anthropic" => ProviderKind::Anthropic,
                    _ => ProviderKind::OpenAICompatible {
                        base_url: if resolved_url.is_empty() {
                            "https://api.openai.com/v1".to_string()
                        } else {
                            resolved_url.trim_end_matches('/').to_string()
                        },
                    },
                };
                Ok(Self {
                    kind,
                    model_name: model_name.to_string(),
                    api_key: resolved_key,
                    temperature,
                    builtin_offline: false,
                    thinking_enabled: supports_reasoning(model_name),
                    client: http,
                })
            }
            "external_local" => {
                let normalized = normalize_base_url(base_url)?;
                let resolved_key = if !api_key.trim().is_empty() {
                    api_key.trim().to_string()
                } else {
                    get_api_key("external_local").unwrap_or_else(|| "local_proxy".to_string())
                };
                Ok(Self {
                    kind: ProviderKind::OpenAICompatible {
                        base_url: normalized,
                    },
                    model_name: model_name.to_string(),
                    api_key: resolved_key,
                    temperature,
                    builtin_offline: false,
                    thinking_enabled: false,
                    client: http,
                })
            }
            "builtin_offline" => {
                let p = port.ok_or_else(|| {
                    anyhow::anyhow!("port must be provided for builtin_offline mode")
                })?;
                let resolved_key = if !api_key.trim().is_empty() {
                    api_key.trim().to_string()
                } else {
                    "local_offline".to_string()
                };
                Ok(Self {
                    kind: ProviderKind::OpenAICompatible {
                        base_url: format!("http://127.0.0.1:{p}/v1"),
                    },
                    model_name: model_name.to_string(),
                    api_key: resolved_key,
                    temperature,
                    builtin_offline: true,
                    thinking_enabled: false,
                    client: http,
                })
            }
            other => bail!("Unknown execution mode: {other}"),
        }
    }

    async fn call_openai_compatible(
        &self,
        base_url: &str,
        system_prompt: &str,
        user_prompt: &str,
        max_tokens: Option<u32>,
        json_mode: bool,
    ) -> Result<String> {
        let mut messages = Vec::new();
        if !system_prompt.is_empty() {
            messages.push(json!({"role": "system", "content": system_prompt}));
        }
        messages.push(json!({"role": "user", "content": user_prompt}));

        let mut body = json!({
            "model": self.model_name,
            "messages": messages,
            "temperature": self.temperature,
        });
        if let Some(limit) = max_tokens {
            if !self.thinking_enabled {
                body["max_tokens"] = json!(limit);
            }
        }
        if json_mode {
            body["response_format"] = json!({"type": "json_object"});
        }

        let resp = self
            .client
            .post(format!("{base_url}/chat/completions"))
            .bearer_auth(&self.api_key)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        let data: Value = resp.json().await?;
        let text = data
            .get("choices")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        Ok(text)
    }

    async fn call_google(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        max_tokens: Option<u32>,
        json_mode: bool,
    ) -> Result<String> {
        let url = format!(
            "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
            self.model_name
        );
        let mut gen_cfg = json!({"temperature": self.temperature});
        if let Some(limit) = max_tokens {
            if !self.thinking_enabled {
                gen_cfg["maxOutputTokens"] = json!(limit);
            }
        }
        if json_mode {
            gen_cfg["responseMimeType"] = json!("application/json");
        }
        let mut body = json!({
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": gen_cfg,
        });
        if !system_prompt.is_empty() {
            body["systemInstruction"] = json!({"parts": [{"text": system_prompt}]});
        }
        let resp = self
            .client
            .post(url)
            .header("x-goog-api-key", &self.api_key)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        let data: Value = resp.json().await?;
        let text = data
            .get("candidates")
            .and_then(|c| c.get(0))
            .and_then(|c| c.get("content"))
            .and_then(|c| c.get("parts"))
            .and_then(|p| p.as_array())
            .map(|parts| {
                parts
                    .iter()
                    .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                    .collect::<Vec<_>>()
                    .join("")
            })
            .unwrap_or_default();
        Ok(text)
    }

    async fn call_anthropic(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        max_tokens: Option<u32>,
    ) -> Result<String> {
        let tokens = if self.thinking_enabled {
            8192
        } else {
            max_tokens.unwrap_or(4096)
        };
        let mut body = json!({
            "model": self.model_name,
            "max_tokens": tokens,
            "messages": [{"role": "user", "content": user_prompt}],
        });
        if !self.thinking_enabled {
            body["temperature"] = json!(self.temperature);
        }
        if !system_prompt.is_empty() {
            body["system"] = json!(system_prompt);
        }
        let resp = self
            .client
            .post("https://api.anthropic.com/v1/messages")
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2023-06-01")
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        let data: Value = resp.json().await?;
        let text = data
            .get("content")
            .and_then(|c| c.as_array())
            .map(|blocks| {
                blocks
                    .iter()
                    .filter_map(|b| {
                        if b.get("type").and_then(|t| t.as_str()) == Some("text") {
                            b.get("text").and_then(|t| t.as_str())
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("")
            })
            .unwrap_or_default();
        Ok(text)
    }
}

#[async_trait]
impl ChatClient for HttpChatClient {
    async fn complete_text(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        max_tokens: Option<u32>,
    ) -> Result<String> {
        match &self.kind {
            ProviderKind::Google => {
                self.call_google(system_prompt, user_prompt, max_tokens, false)
                    .await
            }
            ProviderKind::Anthropic => {
                self.call_anthropic(system_prompt, user_prompt, max_tokens)
                    .await
            }
            ProviderKind::OpenAICompatible { base_url } => {
                self.call_openai_compatible(base_url, system_prompt, user_prompt, max_tokens, false)
                    .await
            }
        }
    }

    async fn complete_json(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        schema_hint: &str,
    ) -> Result<String> {
        let sys = format!(
            "{system_prompt}\n\nRespond strictly with a single valid JSON object matching this schema (no markdown fences, no prose):\n{schema_hint}"
        );
        match &self.kind {
            ProviderKind::Google => self.call_google(&sys, user_prompt, None, true).await,
            ProviderKind::Anthropic => self.call_anthropic(&sys, user_prompt, None).await,
            ProviderKind::OpenAICompatible { base_url } => {
                self.call_openai_compatible(base_url, &sys, user_prompt, None, true)
                    .await
            }
        }
    }

    fn is_builtin_offline(&self) -> bool {
        self.builtin_offline
    }
}

fn sanitize_error_message(msg: &str, secret: &str) -> String {
    if !secret.is_empty() {
        msg.replace(secret, "[REDACTED]")
    } else {
        msg.to_string()
    }
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

/// Execute a minimal 1-token connectivity/auth smoke test against the configured AI engine.
pub async fn arun_smoke_test(
    execution_mode: &str,
    model_name: &str,
    provider_id: &str,
    api_key: &str,
    base_url: &str,
    port: Option<u16>,
    timeout_secs: u64,
) -> SmokeTestResult {
    let started = Instant::now();
    let client = match HttpChatClient::from_mode(
        execution_mode,
        model_name,
        provider_id,
        api_key,
        base_url,
        port,
        0.0,
    ) {
        Ok(c) => c,
        Err(e) => {
            return SmokeTestResult {
                ok: false,
                latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                response_preview: String::new(),
                error: Some(sanitize_error_message(&e.to_string(), api_key)),
            };
        }
    };

    let effective_timeout = if client.thinking_enabled && timeout_secs >= 5 {
        timeout_secs.max(25)
    } else {
        timeout_secs
    };

    match tokio::time::timeout(
        Duration::from_secs(effective_timeout),
        client.complete_text("", "Reply with ok.", Some(1)),
    )
    .await
    {
        Ok(Ok(preview)) => SmokeTestResult {
            ok: true,
            latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            response_preview: preview.chars().take(64).collect(),
            error: None,
        },
        Ok(Err(e)) => SmokeTestResult {
            ok: false,
            latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            response_preview: String::new(),
            error: Some(sanitize_error_message(&e.to_string(), api_key)),
        },
        Err(_) => SmokeTestResult {
            ok: false,
            latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            response_preview: String::new(),
            error: Some(format!("Smoke test timed out after {effective_timeout}s")),
        },
    }
}

/// Validate a Tavily API key with a minimal live search request.
pub async fn arun_tavily_smoke_test(tavily_key: &str, timeout_secs: u64) -> SmokeTestResult {
    let started = Instant::now();
    let key = tavily_key.trim();
    if key.is_empty() {
        return SmokeTestResult {
            ok: false,
            latency_ms: 0.0,
            response_preview: String::new(),
            error: Some("Missing Tavily API key.".to_string()),
        };
    }

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return SmokeTestResult {
                ok: false,
                latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
                response_preview: String::new(),
                error: Some(sanitize_error_message(&e.to_string(), key)),
            };
        }
    };

    let body = json!({
        "api_key": key,
        "query": "Windows troubleshooting health check",
        "max_results": 1,
        "search_depth": "basic"
    });

    match client
        .post("https://api.tavily.com/search")
        .json(&body)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => SmokeTestResult {
            ok: true,
            latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            response_preview: "Tavily API key verified".to_string(),
            error: None,
        },
        Ok(resp) => SmokeTestResult {
            ok: false,
            latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            response_preview: String::new(),
            error: Some(format!("Tavily HTTP {}", resp.status())),
        },
        Err(e) => SmokeTestResult {
            ok: false,
            latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            response_preview: String::new(),
            error: Some(sanitize_error_message(&e.to_string(), key)),
        },
    }
}

/// Run a live Tavily search query and return JSON text.
pub async fn tavily_search(query: &str, api_key: &str, max_results: u32) -> Result<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    let resp = client
        .post("https://api.tavily.com/search")
        .json(&json!({
            "api_key": api_key,
            "query": query,
            "max_results": max_results,
            "search_depth": "basic"
        }))
        .send()
        .await?
        .error_for_status()?;
    let text = resp.text().await?;
    Ok(text)
}
