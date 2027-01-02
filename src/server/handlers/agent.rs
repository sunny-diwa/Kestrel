use super::super::*;

impl FixAIServer {
    pub(super) async fn handle_agent_event(
        self: &Arc<Self>,
        ev: &str,
        payload: Value,
        req_id: Option<String>,
        client_id: u64,
    ) -> Result<()> {
        match ev {
            CLIENT_EVENT_INTAKE_CHAT => {
                let parsed: IntakeChatPayload = serde_json::from_value(payload)?;
                if parsed.new_session {
                    self.state.lock().await.intake_thread_id = None;
                }
                let lock = self.db_manager.check_crash_lock(None)?;
                if lock.locked {
                    if let Some(orph) = lock.orphaned_session {
                        self.send_to(
                            SERVER_EVENT_ERROR,
                            json!({
                                "code": "CRASH_LOCK_ACTIVE",
                                "message": "An incomplete active session exists.",
                                "orphaned_thread_id": orph.thread_id
                            }),
                            req_id,
                            Some(client_id),
                        );
                        return Ok(());
                    }
                }
                let tid = {
                    let mut st = self.state.lock().await;
                    let existing = st
                        .intake_thread_id
                        .as_deref()
                        .and_then(|id| self.db_manager.get_session(id).ok().flatten())
                        .map(|s| s.thread_id);
                    if let Some(id) = existing {
                        id
                    } else {
                        let new_id = format!("sess-{}", &Uuid::new_v4().simple().to_string()[..12]);
                        let title: String = parsed.text.chars().take(80).collect();
                        let engine = if self.mock_mode {
                            "mock".to_string()
                        } else {
                            self.db_manager
                                .get_config("execution_mode", Some("cloud"))?
                                .unwrap_or_else(|| "cloud".to_string())
                        };
                        let model = self
                            .db_manager
                            .get_config("selected_model", Some("mock-model"))?
                            .unwrap_or_else(|| "mock-model".to_string());
                        self.db_manager.create_session(
                            &new_id,
                            &title,
                            &engine,
                            &model,
                            Some(&parsed.text),
                            "paused",
                        )?;
                        st.intake_thread_id = Some(new_id.clone());
                        new_id
                    }
                };
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "generating"}),
                    None,
                    None,
                );
                let conv = self.build_conversation_handler().await;
                let turn = conv.handle_intake_message(&tid, &parsed.text).await?;
                if turn.problem_defined {
                    if let Some(ref refined) = turn.refined_problem {
                        let title: String = refined.chars().take(80).collect();
                        self.db_manager.update_session_status(
                            &tid,
                            "paused",
                            Some(refined),
                            Some(&title),
                        )?;
                    }
                }
                self.send_to(
                    SERVER_EVENT_CHAT_REPLY,
                    json!({
                        "text": turn.reply_text,
                        "proposed_delta": ConversationDelta::default(),
                        "proposed_changes_summary": [],
                        "intake_mode": true,
                        "problem_defined": turn.problem_defined,
                        "refined_problem": turn.refined_problem.clone().unwrap_or_default(),
                        "thread_id": tid
                    }),
                    req_id,
                    None,
                );
                if turn.problem_defined {
                    self.send_to(
                        SERVER_EVENT_AGENT_QUESTION,
                        json!({
                            "id": "start_troubleshooting",
                            "text": turn.reply_text,
                            "buttons": ["Start Troubleshooting"],
                            "refined_problem": turn.refined_problem.unwrap_or(parsed.text),
                            "thread_id": tid,
                            "keep_text_silent": true
                        }),
                        None,
                        None,
                    );
                }
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "idle"}),
                    None,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_START => {
                let parsed: StartPayload = serde_json::from_value(payload)?;
                let lock = self.db_manager.check_crash_lock(None)?;
                if lock.locked {
                    if let Some(orph) = lock.orphaned_session {
                        self.send_to(
                            SERVER_EVENT_ERROR,
                            json!({
                                "code": "CRASH_LOCK_ACTIVE",
                                "message": "An incomplete active session exists.",
                                "orphaned_thread_id": orph.thread_id
                            }),
                            req_id,
                            Some(client_id),
                        );
                        return Ok(());
                    }
                }
                let promoted_tid = parsed
                    .thread_id
                    .as_deref()
                    .filter(|id| self.db_manager.get_session(id).ok().flatten().is_some())
                    .map(|s| s.to_string());
                let thread_id = promoted_tid
                    .clone()
                    .unwrap_or_else(|| format!("sess-{}", &Uuid::new_v4().simple().to_string()[..12]));
                let title: String = parsed.problem.chars().take(80).collect();

                if promoted_tid.is_some() {
                    self.db_manager.update_session_status(
                        &thread_id,
                        "active",
                        Some(&parsed.problem),
                        Some(&title),
                    )?;
                } else {
                    let engine = if self.mock_mode {
                        "mock".to_string()
                    } else {
                        self.db_manager
                            .get_config("execution_mode", Some("cloud"))?
                            .unwrap_or_else(|| "cloud".to_string())
                    };
                    let model = self
                        .db_manager
                        .get_config("selected_model", Some("mock-model"))?
                        .unwrap_or_else(|| "mock-model".to_string());
                    self.db_manager.create_session(
                        &thread_id,
                        &title,
                        &engine,
                        &model,
                        Some(&parsed.problem),
                        "active",
                    )?;
                }

                {
                    let mut st = self.state.lock().await;
                    st.active_thread_id = Some(thread_id.clone());
                    st.intake_thread_id = None;
                    st.current_hyp_index = -1;
                    st.current_sol_index = -1;
                    st.current_sol_text.clear();
                    st.current_script.clear();
                    st.evidence_emitted_count = 0;
                    st.pending_ws_keys.clear();
                }
                if let Some(gate) = self.approval_gate.lock().await.as_ref() {
                    gate.cancel_all().await;
                }
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    runner.clear_stop();
                }
                let web_enabled = self
                    .db_manager
                    .get_config("web_search_enabled", Some("false"))?
                    .map(|s| s == "true")
                    .unwrap_or(false);
                let mut initial = TroubleshooterState::new(&thread_id, &parsed.problem);
                initial.web_search_enabled = web_enabled;
                self.spawn_graph_task(Some(initial), thread_id).await;
                Ok(())
            }
            CLIENT_EVENT_STOP => {
                if let Some(gate) = self.approval_gate.lock().await.as_ref() {
                    gate.cancel_all().await;
                }
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    if runner.is_running() {
                        runner.request_stop();
                        return Ok(());
                    }
                }
                let paused = self.state.lock().await.paused_node.clone();
                self.send_to(
                    SERVER_EVENT_PAUSED,
                    json!({"node": paused, "reason": "idle"}),
                    req_id,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_USER_MESSAGE => {
                let parsed: UserMessagePayload = serde_json::from_value(payload)?;
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": "No active troubleshooting session."}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                };
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "generating"}),
                    None,
                    None,
                );
                let state_opt = self
                    .db_manager
                    .load_checkpoint(&tid)
                    .ok()
                    .flatten()
                    .map(|(s, _)| s);
                let conv = self.build_conversation_handler().await;
                let turn = conv
                    .handle_message(&tid, &parsed.text, state_opt.as_ref())
                    .await?;
                self.send_to(
                    SERVER_EVENT_CHAT_REPLY,
                    json!({
                        "text": turn.reply_text,
                        "proposed_delta": turn.proposed_delta,
                        "proposed_changes_summary": turn.proposed_changes_summary
                    }),
                    req_id,
                    None,
                );
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "waiting_for_user"}),
                    None,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_YES_REPLY => {
                let parsed: YesReplyPayload = serde_json::from_value(payload).unwrap_or_default();
                if parsed.question_id == "offline_fallback_failed" {
                    let launch = self
                        .start_offline_llama_from_db(None, None, Some("cpu"))
                        .await;
                    if launch.ok {
                        let _ = self.aconfigure_llm_from_db().await;
                        self.send_to(
                            SERVER_EVENT_CHAT_REPLY,
                            json!({
                                "text": format!("Built-in offline AI restarted in CPU fallback mode on port {}.", launch.port.unwrap_or(0)),
                                "proposed_delta": ConversationDelta::default(),
                                "proposed_changes_summary": []
                            }),
                            req_id,
                            Some(client_id),
                        );
                        self.send_to(
                            SERVER_EVENT_STATUS_CHANGE,
                            json!({"status": "idle"}),
                            None,
                            Some(client_id),
                        );
                    } else {
                        self.send_to(
                            SERVER_EVENT_ERROR,
                            json!({"message": launch.error.unwrap_or_else(|| "CPU retry failed.".to_string())}),
                            req_id,
                            Some(client_id),
                        );
                    }
                    return Ok(());
                }
                if let Some(tid) = parsed.question_id.strip_prefix("crash_lock:") {
                    self.reconcile_orphaned_session(tid, "resume", req_id, client_id)
                        .await;
                    return Ok(());
                }
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    return Ok(());
                };
                let conv = self.build_conversation_handler().await;
                let turn = conv.handle_yes_reply(&tid, &parsed.question_id).await;
                let resume_node = self.resolve_resume_as_node(&parsed.question_id).await;
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    let _ = runner.apply_conversation_delta(&tid, &turn.proposed_delta, resume_node);
                    runner.clear_stop();
                }
                self.db_manager
                    .update_session_status(&tid, "active", None, None)?;
                self.send_to(SERVER_EVENT_RESUMED, json!({}), req_id, None);
                self.spawn_graph_task(None, tid).await;
                Ok(())
            }
            CLIENT_EVENT_NO_REPLY => {
                let parsed: NoReplyPayload = serde_json::from_value(payload).unwrap_or_default();
                if let Some(tid) = parsed.question_id.strip_prefix("crash_lock:") {
                    self.reconcile_orphaned_session(tid, "rollback", req_id, client_id)
                        .await;
                    return Ok(());
                }
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    return Ok(());
                };
                if parsed.question_id == "hypothesis_limit_hit" {
                    self.db_manager
                        .update_session_status(&tid, "archived", None, None)?;
                    self.send_to(
                        SERVER_EVENT_SESSION_END,
                        json!({"summary": "Session stopped after reaching hypothesis limit.", "success": false}),
                        req_id,
                        None,
                    );
                    return Ok(());
                }
                let conv = self.build_conversation_handler().await;
                let turn = conv
                    .handle_no_reply(&tid, &parsed.question_id, &parsed.reason)
                    .await;
                let resume_node = self.resolve_resume_as_node(&parsed.question_id).await;
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    let _ = runner.apply_conversation_delta(&tid, &turn.proposed_delta, resume_node);
                    runner.clear_stop();
                }
                self.db_manager
                    .update_session_status(&tid, "active", None, None)?;
                self.send_to(SERVER_EVENT_RESUMED, json!({}), req_id, None);
                self.spawn_graph_task(None, tid).await;
                Ok(())
            }
            CLIENT_EVENT_RESUME_WITH_CHANGES => {
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    return Ok(());
                };
                let conv = self.build_conversation_handler().await;
                let delta = conv.get_uncommitted_delta(&tid);
                let resume_node = self.resolve_resume_as_node("").await;
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    if let Some(ref d) = delta {
                        let _ = runner.apply_conversation_delta(&tid, d, resume_node);
                    }
                    runner.clear_stop();
                }
                self.db_manager
                    .update_session_status(&tid, "active", None, None)?;
                self.send_to(SERVER_EVENT_RESUMED, json!({}), req_id, None);
                self.spawn_graph_task(None, tid).await;
                Ok(())
            }
            CLIENT_EVENT_RESUME_WITHOUT_CHANGES => {
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    return Ok(());
                };
                let _ = self.db_manager.clear_conversation_delta(&tid);
                if let Some(gate) = self.approval_gate.lock().await.as_ref() {
                    gate.cancel_all().await;
                }
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    runner.clear_stop();
                }
                self.db_manager
                    .update_session_status(&tid, "active", None, None)?;
                self.send_to(SERVER_EVENT_RESUMED, json!({}), req_id, None);
                self.spawn_graph_task(None, tid).await;
                Ok(())
            }
            CLIENT_EVENT_PROBLEM_SOLVED => {
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    return Ok(());
                };
                let conv = self.build_conversation_handler().await;
                conv.record_turn(&tid, "user", "Solved");
                let delta = ConversationDelta {
                    decision: Some("approved".to_string()),
                    ..Default::default()
                };
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    let _ = runner.apply_conversation_delta(
                        &tid,
                        &delta,
                        Some("verification_human_approval"),
                    );
                    runner.clear_stop();
                }
                self.spawn_graph_task(None, tid).await;
                Ok(())
            }
            CLIENT_EVENT_PROBLEM_NOT_SOLVED => {
                let Some(tid) = self.state.lock().await.active_thread_id.clone() else {
                    return Ok(());
                };
                let reason = payload
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("User reported issue still broken")
                    .to_string();
                let conv = self.build_conversation_handler().await;
                conv.record_turn(&tid, "user", &format!("Still broken ({reason})"));
                let delta = ConversationDelta {
                    decision: Some("rejected".to_string()),
                    decision_reason: Some(reason),
                    ..Default::default()
                };
                if let Some(runner) = self.runner.lock().await.as_ref() {
                    let _ = runner.apply_conversation_delta(
                        &tid,
                        &delta,
                        Some("verification_human_approval"),
                    );
                    runner.clear_stop();
                }
                self.spawn_graph_task(None, tid).await;
                Ok(())
            }
            CLIENT_EVENT_SHUTDOWN => {
                self.shutdown_flag.store(true, Ordering::SeqCst);
                self.shutdown_notify.notify_waiters();
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "idle"}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_RECONCILE_SESSION => {
                let parsed: ReconcileSessionPayload = serde_json::from_value(payload)?;
                self.reconcile_orphaned_session(&parsed.thread_id, &parsed.action, req_id, client_id)
                    .await;
                Ok(())
            }
            CLIENT_EVENT_LIST_SESSIONS => {
                let sessions = self.db_manager.list_sessions()?;
                self.send_to(
                    SERVER_EVENT_SESSIONS_LIST,
                    json!({"sessions": sessions}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_LOAD_SESSION => {
                let tid = payload
                    .get("thread_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if self.db_manager.get_session(tid)?.is_none() {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": format!("Session not found: {tid}")}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                }
                self.state.lock().await.active_thread_id = Some(tid.to_string());
                self.send_sync_state(tid, req_id, client_id).await;
                Ok(())
            }
            CLIENT_EVENT_DELETE_SESSION => {
                let tid = payload
                    .get("thread_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let (sdir, pdir) = {
                    let st = self.state.lock().await;
                    (
                        st.runtime_deps.session_base_dir.clone(),
                        st.runtime_deps.program_data_dir.clone(),
                    )
                };
                let deleted =
                    self.db_manager
                        .delete_session(tid, sdir.as_deref(), pdir.as_deref())?;
                {
                    let mut st = self.state.lock().await;
                    if st.active_thread_id.as_deref() == Some(tid) {
                        st.active_thread_id = None;
                    }
                }
                self.send_to(
                    SERVER_EVENT_SESSIONS_LIST,
                    json!({"deleted": deleted, "sessions": self.db_manager.list_sessions()?}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_SYNC_SESSION_STATE => {
                let parsed: SyncSessionStatePayload = serde_json::from_value(payload)?;
                self.send_sync_state(&parsed.thread_id, req_id, client_id)
                    .await;
                Ok(())
            }
            CLIENT_EVENT_CLOSE_CHECK => {
                let active_node = self.state.lock().await.current_node.clone();
                let is_running = self
                    .runner
                    .lock()
                    .await
                    .as_ref()
                    .map(|r| r.is_running())
                    .unwrap_or(false);
                let blocking_repair = is_running
                    && matches!(
                        active_node.as_deref(),
                        Some("script_runner") | Some("auto_rollback")
                    );
                let reason = if blocking_repair {
                    Some("A repair script is currently running on your system. Please wait for it to complete to ensure system stability.")
                } else if is_running {
                    Some("Waiting for the current diagnostic check to finish...")
                } else {
                    None
                };
                if let Some(r) = reason {
                    self.send_to(
                        SERVER_EVENT_CLOSE_WARNING,
                        json!({"reason": r, "blocking_repair": blocking_repair}),
                        None,
                        Some(client_id),
                    );
                }
                self.send_to(
                    SERVER_EVENT_CLOSE_STATUS,
                    json!({
                        "can_close": !blocking_repair,
                        "blocking_repair": blocking_repair,
                        "is_running": is_running,
                        "active_node": active_node,
                        "reason": reason
                    }),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_SET_APPROVAL_MODE => {
                let parsed: crate::protocol::SetApprovalModePayload =
                    serde_json::from_value(payload)?;
                let mode = ApprovalMode::parse(&parsed.mode);
                self.db_manager
                    .set_config("approval_mode", mode.as_str())?;
                if let Some(gate) = self.approval_gate.lock().await.as_ref() {
                    gate.set_mode(mode).await;
                }
                self.send_to(
                    SERVER_EVENT_SETTINGS_DATA,
                    self.build_settings_payload(),
                    req_id,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_GET_OPEN_EXPOSURES => {
                let parsed: crate::protocol::OpenExposuresPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let list = self.db_manager.list_open_exposures(parsed.only_open)?;
                self.send_to(
                    SERVER_EVENT_OPEN_EXPOSURES_DATA,
                    json!({"exposures": list}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_CLOSE_EXPOSURE => {
                let parsed: crate::protocol::CloseExposurePayload =
                    serde_json::from_value(payload)?;
                let all = self.db_manager.list_open_exposures(false)?;
                let Some(record) = all.into_iter().find(|r| r.exposure_id == parsed.exposure_id)
                else {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": format!("Exposure record {} not found.", parsed.exposure_id)}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                };
                let reclose_script = record.reclose_commands.join("\n");
                if reclose_script.trim().is_empty() {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": "No re-close commands recorded for this exposure."}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                }
                let gate_opt = self.approval_gate.lock().await.clone();
                let deps = self.state.lock().await.runtime_deps.clone();
                let approved = if let Some(gate) = gate_opt {
                    let mode = gate.mode().await;
                    let assessment = verify_and_explain_command(
                        &reclose_script,
                        "close_exposure",
                        mode,
                        deps.llm.as_deref(),
                        deps.mock_mode,
                    )
                    .await;
                    if assessment.blocked {
                        self.send_to(
                            SERVER_EVENT_ERROR,
                            json!({"message": assessment.block_reason.unwrap_or_else(|| "Re-close command blocked by guardrails.".to_string())}),
                            req_id,
                            Some(client_id),
                        );
                        return Ok(());
                    }
                    gate.request_approval(&record.thread_id, assessment)
                        .await
                        .approved
                } else {
                    false
                };
                if !approved {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": "Re-close command was denied or cancelled."}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                }
                let res = crate::runner::run_phase_with_watchdog(
                    crate::runner::build_shell_command(&reclose_script),
                    1,
                    1,
                    deps.phase_timeout.min(120.0),
                    Some(&reclose_script),
                    None,
                    false,
                    deps.subprocess_executor.as_ref(),
                )
                .await;
                let now_ms = chrono::Utc::now().timestamp_millis();
                match res {
                    Ok(pr) if pr.exit_code == 0 && !pr.fatal => {
                        let _ = self.db_manager.mark_exposure_status(
                            &record.exposure_id,
                            "closed",
                            "Re-close commands completed cleanly.",
                            Some(now_ms),
                        );
                    }
                    Ok(pr) => {
                        let _ = self.db_manager.mark_exposure_status(
                            &record.exposure_id,
                            "failed",
                            &format!("Re-close exited {}: {}", pr.exit_code, pr.stderr),
                            None,
                        );
                    }
                    Err(e) => {
                        let _ = self.db_manager.mark_exposure_status(
                            &record.exposure_id,
                            "failed",
                            &format!("Re-close error: {e}"),
                            None,
                        );
                    }
                }
                let list = self.db_manager.list_open_exposures(true)?;
                self.send_to(
                    SERVER_EVENT_OPEN_EXPOSURES_DATA,
                    json!({"exposures": list}),
                    req_id,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_COMPACT_MEMORY => {
                let parsed: crate::protocol::CompactMemoryPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let active_tid = {
                    let st = self.state.lock().await;
                    parsed
                        .thread_id
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| st.active_thread_id.clone())
                        .or_else(|| st.intake_thread_id.clone())
                };
                let Some(tid) = active_tid else {
                    self.send_to(
                        SERVER_EVENT_COMPACTION_DATA,
                        json!({"thread_id": Value::Null, "compaction": Value::Null, "did_compact": false}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                };
                let handler = self.build_conversation_handler().await;
                let win = handler.compact_now(&tid, &parsed.problem_hint).await?;
                self.send_to(
                    SERVER_EVENT_COMPACTION_DATA,
                    json!({
                        "thread_id": tid,
                        "compaction": win.as_ref().and_then(|w| w.compaction.clone()),
                        "did_compact": win.as_ref().map(|w| w.did_compact).unwrap_or(false),
                        "estimated_tokens": win.as_ref().map(|w| w.estimated_tokens).unwrap_or(0),
                    }),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_GET_COMPACTION => {
                let parsed: crate::protocol::GetCompactionPayload =
                    serde_json::from_value(payload)?;
                let compaction = self
                    .db_manager
                    .get_conversation_compaction(&parsed.thread_id)?
                    .and_then(|(_, raw, _)| serde_json::from_str::<Value>(&raw).ok());
                self.send_to(
                    SERVER_EVENT_COMPACTION_DATA,
                    json!({
                        "thread_id": parsed.thread_id,
                        "compaction": compaction,
                        "did_compact": false,
                    }),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_GET_EVAL_RESULTS => {
                let parsed: crate::protocol::GetEvalResultsPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let results = self
                    .db_manager
                    .list_eval_results(parsed.thread_id.as_deref(), parsed.limit)?;
                self.send_to(
                    SERVER_EVENT_EVAL_RESULTS_DATA,
                    json!({
                        "results": results,
                        "langsmith_active": crate::langsmith::global_tracer().is_some(),
                    }),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_RUN_JUDGE_EVAL => {
                let parsed: crate::protocol::RunJudgeEvalPayload =
                    serde_json::from_value(payload)?;
                let Some((state, _)) = self.db_manager.load_checkpoint(&parsed.thread_id)? else {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": format!("No checkpoint found for session {}.", parsed.thread_id)}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                };
                let deps = self.state.lock().await.runtime_deps.clone();
                let Some(ref llm) = deps.llm else {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": "No LLM configured to run judge evaluation."}),
                        req_id,
                        Some(client_id),
                    );
                    return Ok(());
                };
                let scores = crate::evaluators::evaluate_with_judge(
                    &state,
                    if state.problem_resolved { "completed" } else { "paused" },
                    &[],
                    llm.as_ref(),
                )
                .await?;
                let now_ms = chrono::Utc::now().timestamp_millis();
                for s in &scores {
                    let row = crate::db::EvalResultRow {
                        eval_id: format!("{}:{}", parsed.thread_id, s.evaluator),
                        thread_id: parsed.thread_id.clone(),
                        trace_id: None,
                        evaluator: s.evaluator.clone(),
                        score: s.score,
                        passed: s.passed,
                        comment: s.comment.clone(),
                        details_json: serde_json::to_string(&s.details).unwrap_or_else(|_| "{}".to_string()),
                        created_at_ms: now_ms,
                    };
                    let _ = self.db_manager.record_eval_result(&row);
                }
                let results = self.db_manager.list_eval_results(None, 50)?;
                self.send_to(
                    SERVER_EVENT_EVAL_RESULTS_DATA,
                    json!({
                        "results": results,
                        "langsmith_active": crate::langsmith::global_tracer().is_some(),
                    }),
                    req_id,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_GET_AGENT_MEMORY => {
                let parsed: crate::protocol::GetAgentMemoryPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let memories = self.db_manager.list_agent_memory(
                    parsed.os_name.as_deref(),
                    parsed.kind.as_deref(),
                    parsed.limit,
                )?;
                self.send_to(
                    SERVER_EVENT_AGENT_MEMORY_DATA,
                    json!({"memories": memories}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_DELETE_AGENT_MEMORY => {
                let parsed: crate::protocol::DeleteAgentMemoryPayload =
                    serde_json::from_value(payload)?;
                let _ = self.db_manager.delete_agent_memory(&parsed.memory_id)?;
                let memories = self.db_manager.list_agent_memory(None, None, 100)?;
                self.send_to(
                    SERVER_EVENT_AGENT_MEMORY_DATA,
                    json!({"memories": memories}),
                    req_id,
                    None,
                );
                Ok(())
            }
            CLIENT_EVENT_SUBMIT_USER_FEEDBACK => {
                let parsed: crate::protocol::SubmitUserFeedbackPayload =
                    serde_json::from_value(payload)?;
                let clamped = if parsed.score.is_finite() {
                    parsed.score.clamp(0.0, 1.0)
                } else {
                    anyhow::bail!("Feedback score must be a finite number in 0.0..=1.0.");
                };
                let safe_comment = crate::langsmith::redact_langsmith_text(&parsed.comment, &[]);
                let now_ms = chrono::Utc::now().timestamp_millis();
                let eval_row = crate::db::EvalResultRow {
                    eval_id: format!("{}:user_feedback", parsed.thread_id),
                    thread_id: parsed.thread_id.clone(),
                    trace_id: parsed.trace_id.clone(),
                    evaluator: "user_feedback".to_string(),
                    score: clamped,
                    passed: clamped >= 0.5,
                    comment: safe_comment.clone(),
                    details_json: json!({"source": "human_ui"}).to_string(),
                    created_at_ms: now_ms,
                };
                self.db_manager.record_eval_result(&eval_row)?;
                if !safe_comment.trim().is_empty() {
                    let kind = if clamped >= 0.5 {
                        crate::agent_memory::MemoryKind::KnownFix
                    } else {
                        crate::agent_memory::MemoryKind::FailedAttempt
                    };
                    let _ = crate::agent_memory::AgentMemoryStore::new().remember(
                        &self.db_manager,
                        kind,
                        std::env::consts::OS,
                        &format!("user-feedback-{}", parsed.thread_id),
                        &safe_comment,
                        vec!["user-feedback".to_string()],
                        Some(&parsed.thread_id),
                    );
                }
                if let Some(ref tid) = parsed.trace_id {
                    if let Ok(run_uuid) = uuid::Uuid::parse_str(tid) {
                        crate::langsmith::post_global_feedback(
                            run_uuid,
                            "user_feedback",
                            clamped,
                            &safe_comment,
                        )
                        .await;
                    }
                }
                self.send_to(
                    SERVER_EVENT_FEEDBACK_ACK,
                    json!({"ok": true, "thread_id": parsed.thread_id, "score": clamped}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            CLIENT_EVENT_COMMAND_APPROVAL_RESPONSE => {
                let parsed: crate::protocol::CommandApprovalResponsePayload =
                    serde_json::from_value(payload)?;
                let handled = if let Some(gate) = self.approval_gate.lock().await.as_ref() {
                    gate.respond(
                        &parsed.approval_id,
                        CommandApprovalDecision {
                            approved: parsed.approved,
                            reason: parsed.reason,
                        },
                    )
                    .await
                } else {
                    false
                };
                if !handled {
                    self.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": format!("No pending command approval found for id {}", parsed.approval_id)}),
                        req_id,
                        Some(client_id),
                    );
                }
                Ok(())
            }
            CLIENT_EVENT_GET_APPROVAL_HISTORY => {
                let parsed: crate::protocol::ApprovalHistoryPayload =
                    serde_json::from_value(payload).unwrap_or_default();
                let entries = self.db_manager.list_command_approvals(parsed.limit)?;
                self.send_to(
                    SERVER_EVENT_COMMAND_APPROVAL_HISTORY_DATA,
                    json!({"entries": entries}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
            other => {
                self.send_to(
                    SERVER_EVENT_ERROR,
                    json!({"message": format!("Unsupported event type: {other}")}),
                    req_id,
                    Some(client_id),
                );
                Ok(())
            }
        }
    }

    async fn reconcile_orphaned_session(
        self: &Arc<Self>,
        thread_id: &str,
        action: &str,
        req_id: Option<String>,
        client_id: u64,
    ) {
        if action == "resume" {
            let _ = self
                .db_manager
                .reconcile_orphaned_session(thread_id, "resume");
            let sdir = {
                let mut st = self.state.lock().await;
                st.active_thread_id = Some(thread_id.to_string());
                st.runtime_deps.session_base_dir.clone()
            };
            let _ = prepare_post_reboot_resume(&self.db_manager, thread_id, sdir.as_deref());
            self.send_sync_state(thread_id, req_id, client_id).await;
            self.spawn_graph_task(None, thread_id.to_string()).await;
            return;
        }
        if action == "rollback" {
            let mut rollback_err: Option<String> = None;
            if let Ok(Some((s, _))) = self.db_manager.load_checkpoint(thread_id) {
                if let Some(rb_code) = s.rollback_code.as_deref().filter(|c| !c.trim().is_empty()) {
                    let deps = self.state.lock().await.runtime_deps.clone();
                    match crate::nodes::authorize_command_execution(
                        thread_id,
                        "reconcile_rollback",
                        rb_code,
                        &deps,
                    )
                    .await
                    {
                        Err(reason) => {
                            rollback_err = Some(reason);
                        }
                        Ok(()) => {
                            let sdir = get_session_dir(thread_id, deps.session_base_dir.as_deref());
                            match run_phase_with_watchdog(
                                build_shell_command(rb_code),
                                1,
                                1,
                                deps.phase_timeout,
                                Some(rb_code),
                                Some(&sdir),
                                false,
                                deps.subprocess_executor.as_ref(),
                            )
                            .await
                            {
                                Ok(res) if res.exit_code == 0 && !res.fatal => {}
                                Ok(res) => {
                                    rollback_err = Some(if !res.stderr.trim().is_empty() {
                                        res.stderr
                                    } else if !res.reason.trim().is_empty() {
                                        res.reason
                                    } else {
                                        format!("Rollback exited with code {}", res.exit_code)
                                    });
                                }
                                Err(e) => {
                                    rollback_err = Some(e.to_string());
                                }
                            }
                        }
                    }
                }
            }
            if let Some(err) = rollback_err {
                self.send_to(
                    SERVER_EVENT_SESSION_END,
                    json!({
                        "summary": format!("Orphaned session {thread_id} rollback failed or was denied: {err}"),
                        "success": false,
                        "error": err
                    }),
                    req_id,
                    None,
                );
                return;
            }
            let _ = self
                .db_manager
                .reconcile_orphaned_session(thread_id, "rollback_completed");
            self.send_to(
                SERVER_EVENT_SESSION_END,
                json!({"summary": format!("Orphaned session {thread_id} reconciled and rolled back."), "success": true}),
                req_id,
                None,
            );
            return;
        }
        let _ = self
            .db_manager
            .reconcile_orphaned_session(thread_id, "archive");
        self.send_to(
            SERVER_EVENT_SESSION_END,
            json!({"summary": format!("Orphaned session {thread_id} archived."), "success": true}),
            req_id,
            None,
        );
    }
}
