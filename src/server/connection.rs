use super::*;

impl FixAIServer {
    pub(super) async fn handle_connection(self: Arc<Self>, stream: TcpStream) -> Result<()> {
        const MAX_WS_CLIENTS: usize = 32;
        {
            let count = self.clients.lock().unwrap_or_else(|e| e.into_inner()).len();
            if count >= MAX_WS_CLIENTS {
                anyhow::bail!("Maximum concurrent WebSocket clients ({MAX_WS_CLIENTS}) reached.");
            }
        }
        let expected_token = self.token.clone();
        let expected_auth = format!("Bearer {expected_token}");
        let enforce_loopback_host = is_loopback_host(&self.host);
        let ws_cfg = WebSocketConfig {
            max_message_size: Some(4 * 1024 * 1024),
            max_frame_size: Some(1 * 1024 * 1024),
            ..Default::default()
        };
        let ws_stream = accept_hdr_async_with_config(
            stream,
            move |req: &Request, resp: Response| {
                // DNS rebinding defense: require loopback Host when bound to loopback.
                if enforce_loopback_host {
                    let host_hdr = req
                        .headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .trim();
                    let host_ok = if host_hdr.is_empty() {
                        false
                    } else {
                        format!("http://{host_hdr}")
                            .parse::<http::Uri>()
                            .ok()
                            .and_then(|u| u.host().map(is_loopback_host))
                            .unwrap_or(false)
                    };
                    if !host_ok {
                        let mut err: ErrorResponse =
                            ErrorResponse::new(Some("Forbidden Host\n".to_string()));
                        *err.status_mut() = StatusCode::FORBIDDEN;
                        return Err(err);
                    }
                }

                // Exact Origin URI verification (blocks http://localhost.attacker.example & null).
                if let Some(raw_origin) = req.headers().get("origin") {
                    let origin = raw_origin.to_str().unwrap_or("").trim();
                    let origin_lower = origin.to_lowercase();
                    let origin_allowed = if origin_lower.starts_with("file://")
                        || origin_lower.starts_with("app://")
                    {
                        true
                    } else if let Ok(uri) = origin.parse::<http::Uri>() {
                        let scheme_ok = matches!(uri.scheme_str(), Some("http") | Some("https"));
                        let host_ok = uri.host().map(is_loopback_host).unwrap_or(false);
                        scheme_ok && host_ok
                    } else {
                        false
                    };
                    if !origin_allowed {
                        let mut err: ErrorResponse =
                            ErrorResponse::new(Some("Forbidden Origin\n".to_string()));
                        *err.status_mut() = StatusCode::FORBIDDEN;
                        return Err(err);
                    }
                }

                let auth_header = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .trim();
                let header_valid: bool =
                    auth_header.as_bytes().ct_eq(expected_auth.as_bytes()).into();
                let query_token = req
                    .uri()
                    .query()
                    .and_then(|q| {
                        q.split('&')
                            .find_map(|pair| pair.strip_prefix("token="))
                    })
                    .map(percent_decode_query_value)
                    .unwrap_or_default();
                let query_valid: bool =
                    query_token.as_bytes().ct_eq(expected_token.as_bytes()).into();
                if !(header_valid || query_valid) {
                    let mut err: ErrorResponse =
                        ErrorResponse::new(Some("Unauthorized\n".to_string()));
                    *err.status_mut() = StatusCode::UNAUTHORIZED;
                    return Err(err);
                }
                Ok(resp)
            },
            Some(ws_cfg),
        )
        .await?;

        let client_id = self.next_client_id.fetch_add(1, Ordering::Relaxed);
        let (mut ws_write, mut ws_read) = ws_stream.split();
        let (tx, mut rx) = mpsc::channel::<String>(256);

        {
            let mut guard = self.clients.lock().expect("clients mutex poisoned");
            guard.insert(client_id, tx);
        }

        let writer_handle = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if ws_write.send(Message::Text(msg.into())).await.is_err() {
                    break;
                }
            }
        });

        // Re-send any pending command approval prompts and open exposures on connect/reload.
        if let Some(gate) = self.approval_gate.lock().await.as_ref() {
            for req in gate.pending_requests().await {
                if let Ok(val) = serde_json::to_value(&req) {
                    self.send_to(
                        SERVER_EVENT_COMMAND_APPROVAL_REQUEST,
                        val,
                        None,
                        Some(client_id),
                    );
                }
            }
        }
        if let Ok(open_exps) = self.db_manager.list_open_exposures(true) {
            if !open_exps.is_empty() {
                self.send_to(
                    SERVER_EVENT_OPEN_EXPOSURES_DATA,
                    json!({"exposures": open_exps}),
                    None,
                    Some(client_id),
                );
            }
        }

        // Trigger pending post-reboot resume or crash lock prompt on initial connection
        let pending_resume = {
            let mut st = self.state.lock().await;
            st.pending_resume_thread_id.take()
        };
        if let Some(tid) = pending_resume {
            self.spawn_graph_task(None, tid).await;
        } else if let Ok(crash_lock) = self
            .db_manager
            .check_crash_lock(self.resume_thread_id.as_deref())
        {
            if crash_lock.locked {
                if let Some(orphaned) = crash_lock.orphaned_session {
                    self.send_to(
                        SERVER_EVENT_AGENT_QUESTION,
                        json!({
                            "id": format!("crash_lock:{}", orphaned.thread_id),
                            "text": format!(
                                "An incomplete active session was found ('{}'). Resume or roll back/archive it before starting a new session.",
                                if orphaned.title.is_empty() { &orphaned.thread_id } else { &orphaned.title }
                            ),
                            "buttons": ["Resume Session", "Roll Back / Archive"]
                        }),
                        None,
                        Some(client_id),
                    );
                }
            }
        }

        while let Some(msg_res) = ws_read.next().await {
            let msg = match msg_res {
                Ok(m) => m,
                Err(_) => break,
            };
            match msg {
                Message::Text(text) => match serde_json::from_str::<WSEnvelope>(&text) {
                    Ok(env) => {
                        self.dispatch_client_event(env, client_id).await;
                    }
                    Err(e) => {
                        self.send_to(
                            SERVER_EVENT_ERROR,
                            json!({"message": format!("Invalid WSEnvelope: {e}")}),
                            None,
                            Some(client_id),
                        );
                    }
                },
                Message::Close(_) => break,
                _ => {}
            }
        }

        {
            let mut subs = self.stats_subscribers.lock().expect("stats_subscribers lock");
            subs.remove(&client_id);
        }
        {
            let mut guard = self.clients.lock().expect("clients mutex poisoned");
            guard.remove(&client_id);
        }
        writer_handle.abort();
        Ok(())
    }
}
