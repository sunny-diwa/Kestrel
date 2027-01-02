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
use crate::external_llm_manager::{normalize_base_url, validate_outbound_url};
use crate::models_dev_manager::{
    default_provider_base_url, ModelsDevManager, GROQ_BASE_URL, GROQ_DEFAULT_MODEL,
};

/// Parse a single `.env` line into `(KEY, VALUE)`, ignoring comments/blanks and stripping quotes.
pub fn parse_dotenv_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let trimmed = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
    let (key, raw_val) = trimmed.split_once('=')?;
    let k = key.trim();
    if k.is_empty() {
        return None;
    }
    let mut v = raw_val.trim();
    if (v.starts_with('"') && v.ends_with('"') && v.len() >= 2)
        || (v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2)
    {
        v = &v[1..v.len() - 1];
    }
    Some((k.to_string(), v.to_string()))
}

/// Lightweight zero-dependency `.env` loader that never overwrites existing process env vars.
pub fn load_dotenv_if_present() {
    let path = std::path::Path::new(".env");
    let Ok(contents) = std::fs::read_to_string(path) else {
        return;
    };
    for line in contents.lines() {
        if let Some((k, v)) = parse_dotenv_line(line) {
            if std::env::var_os(&k).is_none() {
                std::env::set_var(&k, v);
            }
        }
    }
}

/// Look up an API key from environment variables as a fallback after Credential Manager.
pub fn env_api_key_for_provider(provider_id: &str) -> Option<String> {
    let vars: &[&str] = match provider_id.trim().to_lowercase().as_str() {
        "groq" => &["GROQ_API_KEY"],
        "google" | "gemini" => &["GOOGLE_API_KEY", "GEMINI_API_KEY"],
        "mistral" => &["MISTRAL_API_KEY"],
        "nvidia" => &["NVIDIA_API_KEY"],
        "openai" => &["OPENAI_API_KEY"],
        "anthropic" => &["ANTHROPIC_API_KEY"],
        "deepseek" => &["DEEPSEEK_API_KEY"],
        "openrouter" => &["OPENROUTER_API_KEY"],
        "tavily" => &["TAVILY_API_KEY"],
        "langsmith" => &["LANGSMITH_API_KEY", "LANGCHAIN_API_KEY"],
        _ => &[],
    };
    for name in vars {
        if let Ok(val) = std::env::var(name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Resolve an API key from explicit override -> Credential Manager -> environment variable.
pub fn resolve_api_key(provider_id: &str, explicit: &str) -> String {
    let cleaned = explicit.trim();
    if !cleaned.is_empty() {
        return cleaned.to_string();
    }
    get_api_key(provider_id)
        .or_else(|| env_api_key_for_provider(provider_id))
        .unwrap_or_default()
}

/// Resolve the configured Groq model (`GROQ_MODEL` env var or `openai/gpt-oss-120b`).
pub fn resolve_groq_model() -> String {
    std::env::var("GROQ_MODEL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| GROQ_DEFAULT_MODEL.to_string())
}

/// Resolve the configured Groq base URL (`GROQ_BASE_URL` env var or `https://api.groq.com/openai/v1`).
pub fn resolve_groq_base_url() -> String {
    std::env::var("GROQ_BASE_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| GROQ_BASE_URL.to_string())
}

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

/// Optional callback invoked with incremental text deltas during SSE token streaming.
pub type TokenStreamCallback = std::sync::Arc<dyn Fn(String) + Send + Sync>;

/// Parse a single OpenAI-compatible Server-Sent Events line (`data: {...}`) into a text delta.
pub fn parse_sse_delta_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let payload = trimmed.strip_prefix("data:")?.trim();
    if payload.is_empty() || payload == "[DONE]" {
        return None;
    }
    let val: Value = serde_json::from_str(payload).ok()?;
    val.get("choices")?
        .get(0)?
        .get("delta")?
        .get("content")?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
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

    /// Stream incremental text deltas via `on_token`, falling back to `complete_text` by default.
    async fn complete_text_stream(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        max_tokens: Option<u32>,
        on_token: TokenStreamCallback,
    ) -> Result<String> {
        let full = self
            .complete_text(system_prompt, user_prompt, max_tokens)
            .await?;
        if !full.is_empty() {
            on_token(full.clone());
        }
        Ok(full)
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
        if lower_model.contains("gemini") || lower_model.contains("gemma") {
            pid = "google".to_string();
        } else if lower_model.contains("claude") {
            pid = "anthropic".to_string();
        } else if lower_model.contains("gpt-oss")
            || lower_model.contains("allam")
            || lower_model.starts_with("qwen/")
        {
            pid = "groq".to_string();
        } else if lower_model.contains("mistral") || lower_model.contains("codestral") || lower_model.contains("ministral") {
            pid = "mistral".to_string();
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

/// Return `true` when a cloud model supports reasoning/thinking mode.
pub fn supports_reasoning(model_name: &str) -> bool {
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
    /// Convenience constructor pre-configured for Groq Cloud (`GROQ_API_KEY`, `GROQ_MODEL`, `GROQ_BASE_URL`).
    pub fn groq(model_name: Option<&str>, api_key: Option<&str>, temperature: f64) -> Result<Self> {
        let model = model_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(resolve_groq_model);
        let base_url = resolve_groq_base_url();
        let key = api_key.unwrap_or("");
        Self::from_mode("cloud", &model, "groq", key, &base_url, None, temperature)
    }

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
        let require_https = mode == "cloud";
        let http = reqwest::Client::builder()
            .https_only(require_https)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()?;

        match mode.as_str() {
            "cloud" => {
                let (pid, resolved_url) =
                    resolve_cloud_provider_settings(provider_id, model_name, base_url);
                let resolved_key = resolve_api_key(&pid, api_key);
                if resolved_key.is_empty() {
                    bail!(
                        "Missing API key for cloud provider '{pid}'. Set it in Credential Manager or .env (e.g. GROQ_API_KEY)."
                    );
                }
                let kind = match pid.as_str() {
                    "google" => {
                        if model_name.contains(['/', '?', '#', '\\']) || model_name.contains("..") {
                            bail!("Invalid Google model name '{model_name}'.");
                        }
                        ProviderKind::Google
                    }
                    "anthropic" => ProviderKind::Anthropic,
                    _ => {
                        let raw = if resolved_url.is_empty() {
                            "https://api.openai.com/v1"
                        } else {
                            resolved_url.trim_end_matches('/')
                        };
                        let validated = validate_outbound_url(raw, false)?;
                        ProviderKind::OpenAICompatible {
                            base_url: validated,
                        }
                    }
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
                let is_loopback = normalized
                    .parse::<http::Uri>()
                    .ok()
                    .and_then(|u| u.host().map(crate::external_llm_manager::is_loopback_host))
                    .unwrap_or(false);
                let resolved_key = if !api_key.trim().is_empty() {
                    api_key.trim().to_string()
                } else if is_loopback {
                    get_api_key("external_local").unwrap_or_else(|| "local_proxy".to_string())
                } else {
                    "local_proxy".to_string()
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
    ) -> Result<(String, Option<Value>)> {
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
        let usage = data.get("usage").map(|u| {
            let input_tokens = u.get("prompt_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
            let output_tokens = u
                .get("completion_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let total_tokens = u
                .get("total_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(input_tokens + output_tokens);
            json!({
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "total_tokens": total_tokens,
            })
        });
        Ok((text, usage))
    }

    async fn call_openai_compatible_stream(
        &self,
        base_url: &str,
        system_prompt: &str,
        user_prompt: &str,
        max_tokens: Option<u32>,
        on_token: &TokenStreamCallback,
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
            "stream": true,
        });
        if let Some(limit) = max_tokens {
            if !self.thinking_enabled {
                body["max_tokens"] = json!(limit);
            }
        }

        let mut resp = self
            .client
            .post(format!("{base_url}/chat/completions"))
            .bearer_auth(&self.api_key)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;

        let mut acc = String::new();
        let mut buf: Vec<u8> = Vec::new();
        const MAX_SSE_LINE_BYTES: usize = 256 * 1024;
        while let Some(chunk) = resp.chunk().await? {
            if buf.len().saturating_add(chunk.len()) > 4 * 1024 * 1024 {
                bail!("SSE stream buffer exceeded 4 MiB safety limit.");
            }
            buf.extend_from_slice(&chunk);
            while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let raw_line: Vec<u8> = buf.drain(..=pos).collect();
                if raw_line.len() > MAX_SSE_LINE_BYTES {
                    bail!("SSE line exceeded 256 KiB safety limit.");
                }
                let line = String::from_utf8_lossy(&raw_line);
                if let Some(delta) = parse_sse_delta_line(&line) {
                    acc.push_str(&delta);
                    on_token(delta);
                }
            }
        }
        if !buf.is_empty() {
            let line = String::from_utf8_lossy(&buf);
            if !line.trim().is_empty() {
                if let Some(delta) = parse_sse_delta_line(&line) {
                    acc.push_str(&delta);
                    on_token(delta);
                }
            }
        }
        Ok(acc)
    }

    async fn call_google(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        max_tokens: Option<u32>,
        json_mode: bool,
    ) -> Result<(String, Option<Value>)> {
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
        let usage = data.get("usageMetadata").map(|u| {
            let input_tokens = u
                .get("promptTokenCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let output_tokens = u
                .get("candidatesTokenCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let total_tokens = u
                .get("totalTokenCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(input_tokens + output_tokens);
            json!({
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "total_tokens": total_tokens,
            })
        });
        Ok((text, usage))
    }

    async fn call_anthropic(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        max_tokens: Option<u32>,
    ) -> Result<(String, Option<Value>)> {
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
        let usage = data.get("usage").map(|u| {
            let input_tokens = u.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
            let output_tokens = u.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
            json!({
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "total_tokens": input_tokens + output_tokens,
            })
        });
        Ok((text, usage))
    }

    async fn invoke_traced(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        max_tokens: Option<u32>,
        json_mode: bool,
    ) -> Result<String> {
        if let Some(reason) = crate::agent_memory::check_global_budget_exceeded() {
            bail!("{reason}");
        }
        let provider_label = match &self.kind {
            ProviderKind::Google => "google",
            ProviderKind::Anthropic => "anthropic",
            ProviderKind::OpenAICompatible { .. } if self.builtin_offline => "builtin_offline",
            ProviderKind::OpenAICompatible { .. } => "openai_compatible",
        };
        let run_handle = crate::langsmith::start_global_run(
            &format!("llm.{provider_label}"),
            crate::langsmith::RunType::Llm,
            json!({
                "system": system_prompt,
                "user": user_prompt,
                "max_tokens": max_tokens,
                "json_mode": json_mode,
            }),
            None,
            vec!["kestrel".to_string(), "llm".to_string(), provider_label.to_string()],
            json!({
                "ls_provider": provider_label,
                "ls_model_name": self.model_name,
                "ls_temperature": self.temperature,
                "thinking_enabled": self.thinking_enabled,
                "builtin_offline": self.builtin_offline,
            }),
        );

        let result = match &self.kind {
            ProviderKind::Google => {
                self.call_google(system_prompt, user_prompt, max_tokens, json_mode)
                    .await
            }
            ProviderKind::Anthropic => {
                self.call_anthropic(system_prompt, user_prompt, max_tokens)
                    .await
            }
            ProviderKind::OpenAICompatible { base_url } => {
                if !json_mode {
                    if let Some(cb) = current_token_stream_callback() {
                        match self
                            .call_openai_compatible_stream(
                                base_url,
                                system_prompt,
                                user_prompt,
                                max_tokens,
                                &cb,
                            )
                            .await
                        {
                            Ok(text) => Ok((text, None)),
                            Err(e) => Err(e),
                        }
                    } else {
                        self.call_openai_compatible(
                            base_url,
                            system_prompt,
                            user_prompt,
                            max_tokens,
                            json_mode,
                        )
                        .await
                    }
                } else {
                    self.call_openai_compatible(
                        base_url,
                        system_prompt,
                        user_prompt,
                        max_tokens,
                        json_mode,
                    )
                    .await
                }
            }
        };

        match result {
            Ok((text, usage)) => {
                crate::agent_memory::record_global_llm_usage(
                    system_prompt.len() + user_prompt.len(),
                    text.len(),
                );
                if let Some(run) = run_handle {
                    let extra = usage.map(|u| json!({"usage_metadata": u}));
                    run.finish_ok(json!({"content": text}), extra);
                }
                Ok(text)
            }
            Err(e) => {
                crate::agent_memory::record_global_llm_usage(
                    system_prompt.len() + user_prompt.len(),
                    0,
                );
                let safe_err = sanitize_error_message(&e.to_string(), &self.api_key);
                if let Some(run) = run_handle {
                    run.finish_err(&safe_err, None);
                }
                Err(anyhow::anyhow!("{safe_err}"))
            }
        }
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
        self.invoke_traced(system_prompt, user_prompt, max_tokens, false)
            .await
    }

    async fn complete_text_stream(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        max_tokens: Option<u32>,
        on_token: TokenStreamCallback,
    ) -> Result<String> {
        if let Some(reason) = crate::agent_memory::check_global_budget_exceeded() {
            bail!("{reason}");
        }
        match &self.kind {
            ProviderKind::OpenAICompatible { base_url } => {
                let run_handle = crate::langsmith::start_global_run(
                    "kestrel.llm_stream",
                    crate::langsmith::RunType::Llm,
                    json!({
                        "model": self.model_name,
                        "system_prompt": system_prompt,
                        "user_prompt": user_prompt,
                    }),
                    None,
                    vec!["kestrel".to_string(), "stream".to_string()],
                    json!({"stream": true}),
                );
                let res = self
                    .call_openai_compatible_stream(
                        base_url,
                        system_prompt,
                        user_prompt,
                        max_tokens,
                        &on_token,
                    )
                    .await;
                match res {
                    Ok(text) => {
                        crate::agent_memory::record_global_llm_usage(
                            system_prompt.len() + user_prompt.len(),
                            text.len(),
                        );
                        if let Some(run) = run_handle {
                            run.finish_ok(json!({"output": text}), None);
                        }
                        Ok(text)
                    }
                    Err(e) => {
                        crate::agent_memory::record_global_llm_usage(
                            system_prompt.len() + user_prompt.len(),
                            0,
                        );
                        let safe_err = sanitize_error_message(&e.to_string(), &self.api_key);
                        if let Some(run) = run_handle {
                            run.finish_err(&safe_err, None);
                        }
                        Err(anyhow::anyhow!("{safe_err}"))
                    }
                }
            }
            _ => {
                let full = self
                    .invoke_traced(system_prompt, user_prompt, max_tokens, false)
                    .await?;
                if !full.is_empty() {
                    on_token(full.clone());
                }
                Ok(full)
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
        self.invoke_traced(&sys, user_prompt, None, true).await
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
            error: Some(sanitize_error_message(&e.to_string(), &client.api_key)),
        },
        Err(_) => SmokeTestResult {
            ok: false,
            latency_ms: round2(started.elapsed().as_secs_f64() * 1000.0),
            response_preview: String::new(),
            error: Some(format!("Smoke test timed out after {effective_timeout}s")),
        },
    }
}

fn shared_tavily_client() -> Result<&'static reqwest::Client> {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    if let Some(c) = CLIENT.get() {
        return Ok(c);
    }
    let built = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let _ = CLIENT.set(built);
    Ok(CLIENT.get().expect("initialized shared tavily client"))
}

tokio::task_local! {
    static CURRENT_TOKEN_STREAM_CB: TokenStreamCallback;
}

/// Run an async block with live LLM token streaming enabled for OpenAI-compatible text calls.
pub async fn with_token_stream_callback<F, T>(cb: TokenStreamCallback, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    CURRENT_TOKEN_STREAM_CB.scope(cb, fut).await
}

fn current_token_stream_callback() -> Option<TokenStreamCallback> {
    CURRENT_TOKEN_STREAM_CB.try_with(std::sync::Arc::clone).ok()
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

    let client = match shared_tavily_client() {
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
        .timeout(Duration::from_secs(timeout_secs.max(1)))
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
    let run_handle = crate::langsmith::start_global_run(
        "tavily_search",
        crate::langsmith::RunType::Tool,
        json!({"query": query, "max_results": max_results}),
        None,
        vec!["kestrel".to_string(), "search".to_string()],
        json!({"provider": "tavily"}),
    );
    let client = match shared_tavily_client() {
        Ok(c) => c,
        Err(e) => {
            if let Some(run) = run_handle {
                run.finish_err(&sanitize_error_message(&e.to_string(), api_key), None);
            }
            return Err(e);
        }
    };
    let resp = match client
        .post("https://api.tavily.com/search")
        .json(&json!({
            "api_key": api_key,
            "query": query,
            "max_results": max_results,
            "search_depth": "basic"
        }))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            if let Some(run) = run_handle {
                run.finish_err(&sanitize_error_message(&e.to_string(), api_key), None);
            }
            return Err(e.into());
        }
    };
    let resp = match resp.error_for_status() {
        Ok(r) => r,
        Err(e) => {
            if let Some(run) = run_handle {
                run.finish_err(&sanitize_error_message(&e.to_string(), api_key), None);
            }
            return Err(e.into());
        }
    };
    match resp.text().await {
        Ok(text) => {
            if let Some(run) = run_handle {
                let preview: String = text.chars().take(4000).collect();
                run.finish_ok(json!({"result": preview}), None);
            }
            Ok(text)
        }
        Err(e) => {
            if let Some(run) = run_handle {
                run.finish_err(&sanitize_error_message(&e.to_string(), api_key), None);
            }
            Err(e.into())
        }
    }
}
