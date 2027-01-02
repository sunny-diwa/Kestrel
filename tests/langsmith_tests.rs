//! Integration & unit tests for the native Rust LangSmith tracing client (`src/langsmith.rs`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{TimeZone, Utc};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

use kestrel::langsmith::{
    format_dotted_order_segment, redact_value, set_global_tracer, with_run_context,
    LangSmithConfig, LangSmithTracer, RunType,
};
use kestrel::llm_factory::{ChatClient, HttpChatClient};
use kestrel::runner::build_sanitized_env_from;

/// Spin up a one-shot/multi-request loopback HTTP server capturing raw headers + JSON bodies.
async fn spawn_mock_http_server(
    response_body: &'static str,
) -> (
    String,
    Arc<Mutex<Vec<(String, String, Value)>>>, // (request_line, headers_lowercase, json_body)
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let captured: Arc<Mutex<Vec<(String, String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_c = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                let n = match socket.read(&mut tmp).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let mut content_length = 0usize;
            for line in header_text.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
            }
            while buf.len() < header_end + content_length {
                let n = match socket.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&tmp[..n]);
            }
            let body_slice = &buf[header_end..buf.len().min(header_end + content_length)];
            let json_body: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
            let req_line = header_text.lines().next().unwrap_or("").to_string();
            captured_c
                .lock()
                .expect("capture lock")
                .push((req_line, header_text.to_ascii_lowercase(), json_body));

            let http_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            let _ = socket.write_all(http_resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    (format!("http://{addr}"), captured, handle)
}

#[test]
fn dotted_order_segment_has_no_internal_dots() {
    let ts = Utc.with_ymd_and_hms(2026, 6, 6, 12, 34, 56).unwrap()
        + chrono::Duration::microseconds(78_901);
    let id = Uuid::parse_str("123e4567-e89b-12d3-a456-426614174000").unwrap();
    let seg = format_dotted_order_segment(ts, id);
    assert_eq!(
        seg,
        "20260606T123456078901Z123e4567-e89b-12d3-a456-426614174000"
    );
    assert!(!seg.contains('.'));
}

#[test]
fn redact_value_scrubs_secrets_and_preserves_token_counts() {
    let extra = vec!["custom-secret-value-999".to_string()];
    let input = json!({
        "api_key": "should-hide",
        "nested": {
            "Authorization": "Bearer abcdefgh123456",
            "note": "key is lsv2_pt_1234567890abcdef and gsk_1234567890abcdef and custom-secret-value-999",
            "prompt_tokens": 42,
            "output_tokens": 17,
            "total_tokens": 59
        },
        "x-api-key": "raw-header-secret"
    });

    let redacted = redact_value(&input, &extra);
    assert_eq!(redacted["api_key"], "[REDACTED]");
    assert_eq!(redacted["x-api-key"], "[REDACTED]");
    assert_eq!(redacted["nested"]["Authorization"], "[REDACTED]");
    let note = redacted["nested"]["note"].as_str().unwrap();
    assert!(!note.contains("lsv2_pt_1234567890abcdef"));
    assert!(!note.contains("gsk_1234567890abcdef"));
    assert!(!note.contains("custom-secret-value-999"));
    assert_eq!(redacted["nested"]["prompt_tokens"], 42);
    assert_eq!(redacted["nested"]["output_tokens"], 17);
    assert_eq!(redacted["nested"]["total_tokens"], 59);
}

#[test]
fn sanitized_env_strips_all_langsmith_vars() {
    let vars = vec![
        ("PATH".to_string(), "/usr/bin".to_string()),
        ("LANGSMITH_TRACING".to_string(), "true".to_string()),
        ("LANGSMITH_API_KEY".to_string(), "lsv2_secret_key".to_string()),
        ("LANGSMITH_PROJECT".to_string(), "kestrel".to_string()),
        ("LANGSMITH_ENDPOINT".to_string(), "https://api.smith.langchain.com".to_string()),
        ("LANGSMITH_TENANT_ID".to_string(), "tenant-123".to_string()),
        ("LANGCHAIN_TRACING_V2".to_string(), "true".to_string()),
    ];
    let clean = build_sanitized_env_from(vars);
    assert!(clean.contains_key("PATH"));
    assert!(!clean.contains_key("LANGSMITH_TRACING"));
    assert!(!clean.contains_key("LANGSMITH_API_KEY"));
    assert!(!clean.contains_key("LANGSMITH_PROJECT"));
    assert!(!clean.contains_key("LANGSMITH_ENDPOINT"));
    assert!(!clean.contains_key("LANGSMITH_TENANT_ID"));
    assert!(!clean.contains_key("LANGCHAIN_TRACING_V2"));
}

#[tokio::test]
async fn rejects_insecure_non_loopback_and_metadata_endpoints() {
    let mut cfg_http = LangSmithConfig::new("lsv2_test_key_12345", "kestrel");
    cfg_http.endpoint = "http://api.smith.langchain.com".to_string();
    assert!(LangSmithTracer::new(cfg_http).is_err());

    let mut cfg_meta = LangSmithConfig::new("lsv2_test_key_12345", "kestrel");
    cfg_meta.endpoint = "http://169.254.169.254".to_string();
    assert!(LangSmithTracer::new(cfg_meta).is_err());
}

#[tokio::test]
async fn posts_nested_batch_runs_with_auth_headers_and_redaction() {
    let (endpoint, captured, server_handle) = spawn_mock_http_server(r#"{"status":"ok"}"#).await;

    let mut cfg = LangSmithConfig::new("lsv2_pt_test_secret_token", "kestrel-test");
    cfg.endpoint = endpoint;
    cfg.tenant_id = Some("ws-abc-123".to_string());
    cfg.flush_interval = Duration::from_secs(60);

    let tracer = Arc::new(LangSmithTracer::new(cfg).expect("tracer init"));

    let root = tracer.start_run(
        "kestrel.diagnostic",
        RunType::Chain,
        json!({"issue": "No sound", "api_key": "must-redact"}),
        None,
        vec!["kestrel".to_string()],
        json!({"thread_id": "t-1"}),
    );
    let root_ctx = root.context();

    let child_ctx = with_run_context(root_ctx.clone(), async {
        let child = tracer.start_child(
            "command_gate.verify",
            RunType::Chain,
            json!({"script": "Get-Service"}),
            vec!["security".to_string()],
            json!({"node": "run_evidence_code"}),
        );
        let ctx = child.context();
        child.finish_ok(json!({"verdict": "verified_read_only"}), None);
        ctx
    })
    .await;

    root.finish_ok(json!({"status": "completed"}), None);
    tracer.flush().await.expect("flush ok");
    tracer.shutdown().await;
    server_handle.abort();

    let reqs = captured.lock().expect("lock").clone();
    assert_eq!(reqs.len(), 1);
    let (req_line, headers, body) = &reqs[0];
    assert!(req_line.starts_with("POST /runs/batch "));
    assert!(headers.contains("x-api-key: lsv2_pt_test_secret_token"));
    assert!(headers.contains("x-tenant-id: ws-abc-123"));

    let posts = body["post"].as_array().expect("post array");
    let patches = body["patch"].as_array().expect("patch array");
    assert_eq!(posts.len(), 2);
    assert_eq!(patches.len(), 2);

    assert_eq!(posts[0]["name"], "kestrel.diagnostic");
    assert_eq!(posts[0]["session_name"], "kestrel-test");
    assert_eq!(posts[0]["inputs"]["api_key"], "[REDACTED]");
    assert_eq!(posts[0]["trace_id"], root_ctx.trace_id.to_string());
    assert!(posts[0].get("parent_run_id").is_none());

    assert_eq!(posts[1]["name"], "command_gate.verify");
    assert_eq!(posts[1]["trace_id"], root_ctx.trace_id.to_string());
    assert_eq!(posts[1]["parent_run_id"], root_ctx.run_id.to_string());
    let child_dotted = posts[1]["dotted_order"].as_str().unwrap();
    assert!(child_dotted.starts_with(&format!("{}.", root_ctx.dotted_order)));
    assert_eq!(child_ctx.trace_id, root_ctx.trace_id);
}

#[tokio::test]
async fn dropped_run_handle_emits_error_patch() {
    let (endpoint, captured, server_handle) = spawn_mock_http_server(r#"{"status":"ok"}"#).await;

    let mut cfg = LangSmithConfig::new("lsv2_pt_drop_test_secret", "kestrel-drop");
    cfg.endpoint = endpoint;
    cfg.flush_interval = Duration::from_secs(60);
    let tracer = Arc::new(LangSmithTracer::new(cfg).expect("tracer init"));

    {
        let _abandoned = tracer.start_run(
            "abandoned_node",
            RunType::Chain,
            json!({}),
            None,
            Vec::new(),
            json!({}),
        );
    }

    tracer.flush().await.expect("flush ok");
    tracer.shutdown().await;
    server_handle.abort();

    let reqs = captured.lock().expect("lock").clone();
    assert_eq!(reqs.len(), 1);
    let patches = reqs[0].2["patch"].as_array().expect("patch array");
    assert_eq!(patches.len(), 1);
    assert!(patches[0]["error"]
        .as_str()
        .unwrap()
        .contains("cancelled or dropped"));
}

#[tokio::test]
async fn llm_client_nests_under_task_local_parent_with_usage_metadata() {
    let (ls_endpoint, ls_captured, ls_handle) = spawn_mock_http_server(r#"{"status":"ok"}"#).await;
    let llm_resp = r#"{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}}"#;
    let (llm_endpoint, _llm_captured, llm_handle) = spawn_mock_http_server(llm_resp).await;

    let mut cfg = LangSmithConfig::new("lsv2_pt_nested_llm_test", "kestrel-llm");
    cfg.endpoint = ls_endpoint;
    cfg.flush_interval = Duration::from_secs(60);
    let tracer = Arc::new(LangSmithTracer::new(cfg).expect("tracer init"));
    set_global_tracer(Some(Arc::clone(&tracer)));

    let llm_url = format!("{llm_endpoint}/v1");
    let client = HttpChatClient::from_mode(
        "external_local",
        "test-model",
        "local",
        "local-key",
        &llm_url,
        None,
        0.0,
    )
    .expect("client init");

    let parent = tracer.start_run(
        "hypothesis_generation",
        RunType::Chain,
        json!({"step": 1}),
        None,
        vec!["node".to_string()],
        json!({}),
    );
    let parent_ctx = parent.context();

    let text = with_run_context(parent_ctx.clone(), async {
        client
            .complete_text("sys", "Reply ok", Some(4))
            .await
            .expect("llm call")
    })
    .await;
    assert_eq!(text, "ok");

    parent.finish_ok(json!({"done": true}), None);
    tracer.flush().await.expect("flush ok");
    set_global_tracer(None);
    tracer.shutdown().await;
    ls_handle.abort();
    llm_handle.abort();

    let reqs = ls_captured.lock().expect("lock").clone();
    assert_eq!(reqs.len(), 1);
    let posts = reqs[0].2["post"].as_array().expect("post array");
    let patches = reqs[0].2["patch"].as_array().expect("patch array");
    assert_eq!(posts.len(), 2);

    let llm_post = posts
        .iter()
        .find(|p| p["run_type"] == "llm")
        .expect("llm post");
    assert_eq!(llm_post["parent_run_id"], parent_ctx.run_id.to_string());
    assert_eq!(llm_post["trace_id"], parent_ctx.trace_id.to_string());

    let llm_id = llm_post["id"].as_str().unwrap();
    let llm_patch = patches
        .iter()
        .find(|p| p["id"] == llm_id)
        .expect("llm patch");
    assert_eq!(llm_patch["outputs"]["content"], "ok");
    assert_eq!(llm_patch["extra"]["usage_metadata"]["input_tokens"], 12);
    assert_eq!(llm_patch["extra"]["usage_metadata"]["output_tokens"], 3);
    assert_eq!(llm_patch["extra"]["usage_metadata"]["total_tokens"], 15);
}
