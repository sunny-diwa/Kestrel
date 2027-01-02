use kestrel::llm_factory::{
    parse_dotenv_line, resolve_cloud_provider_settings, supports_reasoning,
};
use kestrel::models_dev_manager::{
    default_provider_base_url, GROQ_BASE_URL, GROQ_DEFAULT_MODEL, GROQ_MODELS, NVIDIA_BASE_URL,
};

#[test]
fn test_groq_default_models_and_endpoints() {
    assert_eq!(default_provider_base_url("groq"), Some(GROQ_BASE_URL));
    assert_eq!(default_provider_base_url("nvidia"), Some(NVIDIA_BASE_URL));
    assert_eq!(GROQ_DEFAULT_MODEL, "openai/gpt-oss-120b");

    let ids: Vec<&str> = GROQ_MODELS.iter().map(|(id, _, _)| *id).collect();
    assert!(ids.contains(&"openai/gpt-oss-120b"));
    assert!(ids.contains(&"openai/gpt-oss-20b"));
    assert!(ids.contains(&"qwen/qwen3.8-27b"));
    assert!(ids.contains(&"allam-2-7b"));
}

#[test]
fn test_groq_provider_resolution_and_reasoning_detection() {
    let (pid, url) = resolve_cloud_provider_settings("", "openai/gpt-oss-120b", "");
    assert_eq!(pid, "groq");
    assert_eq!(url, GROQ_BASE_URL);
    assert!(supports_reasoning("openai/gpt-oss-120b"));
    assert!(supports_reasoning("openai/gpt-oss-20b"));

    let (pid_qwen, _) = resolve_cloud_provider_settings("", "qwen/qwen3.8-27b", "");
    assert_eq!(pid_qwen, "groq");

    let (pid_allam, _) = resolve_cloud_provider_settings("", "allam-2-7b", "");
    assert_eq!(pid_allam, "groq");
    assert!(!supports_reasoning("allam-2-7b"));

    let (pid_gem, _) = resolve_cloud_provider_settings("", "gemma-4-31b-it", "");
    assert_eq!(pid_gem, "google");

    let (pid_mis, url_mis) = resolve_cloud_provider_settings("", "codestral-latest", "");
    assert_eq!(pid_mis, "mistral");
    assert_eq!(url_mis, "https://api.mistral.ai/v1");
}

#[test]
fn test_parse_dotenv_line_handles_comments_quotes_and_export() {
    assert_eq!(parse_dotenv_line(""), None);
    assert_eq!(parse_dotenv_line("   # comment"), None);
    assert_eq!(
        parse_dotenv_line("GROQ_API_KEY=gsk_test123"),
        Some(("GROQ_API_KEY".to_string(), "gsk_test123".to_string()))
    );
    assert_eq!(
        parse_dotenv_line("export GROQ_MODEL=\"openai/gpt-oss-20b\""),
        Some(("GROQ_MODEL".to_string(), "openai/gpt-oss-20b".to_string()))
    );
    assert_eq!(
        parse_dotenv_line("MISTRAL_API_KEY = 'abc'"),
        Some(("MISTRAL_API_KEY".to_string(), "abc".to_string()))
    );
}
