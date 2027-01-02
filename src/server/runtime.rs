use super::*;

impl FixAIServer {
    pub(super) async fn on_runner_event(&self, event_type: &str, payload: &Value) {
        if event_type == "node_start" {
            let node = payload.get("node").and_then(|v| v.as_str()).unwrap_or("");
            let step_key = payload
                .get("step_key")
                .and_then(|v| v.as_str())
                .unwrap_or(node);
            let display = payload
                .get("display_name")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| node_display_name(node));
            {
                let mut st = self.state.lock().await;
                st.current_node = Some(node.to_string());
                if node == "web_search" && step_key.contains(':') {
                    st.pending_ws_keys.push(step_key.to_string());
                }
            }
            self.send_to(
                SERVER_EVENT_NODE_START,
                json!({"node": node, "step_key": step_key, "display_name": display}),
                None,
                None,
            );
            if matches!(
                node,
                "script_runner" | "run_evidence_code" | "verification_runner" | "auto_rollback"
            ) {
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "running_script"}),
                    None,
                    None,
                );
            }
            return;
        }

        if event_type == "node_complete" {
            let node = payload.get("node").and_then(|v| v.as_str()).unwrap_or("");
            let update = payload.get("update").cloned().unwrap_or_else(|| json!({}));
            let mut display = node_display_name(node).to_string();
            let mut step_key = node.to_string();
            let mut details_parts: Vec<String> = Vec::new();

            if node == "intake" {
                if let Some(arr) = update.get("user_facts").and_then(|v| v.as_array()) {
                    for f in arr {
                        if let Some(s) = f.as_str() {
                            details_parts.push(s.to_string());
                        }
                    }
                }
            } else if node == "Evidence_SubGraph" {
                if let Some(ev) = update
                    .get("collected_evidence")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                {
                    let cid = ev
                        .get("parallel_chain_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0");
                    let task = ev.get("task").and_then(|v| v.as_str()).unwrap_or("");
                    step_key = format!("Evidence_SubGraph:{cid}");
                    display = format!("Evidence: {}", task.chars().take(42).collect::<String>());
                    let sum = ev
                        .get("result_summary")
                        .or_else(|| ev.get("stdout_or_stderr"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !sum.is_empty() {
                        details_parts.push(sum.to_string());
                    }
                }
            } else if node == "web_search" {
                if let Some(ws) = update
                    .get("web_search_results")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                {
                    let sid = ws
                        .get("parallel_search_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0");
                    step_key = format!("web_search:{sid}");
                    let mut st = self.state.lock().await;
                    st.pending_ws_keys.retain(|k| k != &step_key);
                    if let Some(q) = ws.get("query").and_then(|v| v.as_str()) {
                        details_parts.push(q.to_string());
                    }
                }
            } else if node == "security_auditor" {
                let verdict = update
                    .get("security_verdict")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let tier = update
                    .get("rollback_tier")
                    .and_then(|v| v.as_str())
                    .unwrap_or("surgical");
                details_parts.push(format!("Verdict: {verdict} | Tier: {tier}"));
                if let Some(fb) = update.get("security_feedback").and_then(|v| v.as_str()) {
                    details_parts.push(fb.to_string());
                }
            }

            let summary_text: String = update
                .get("current_hypothesis")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    if update.get("current_solution").is_some() {
                        Some("Generated remediation plan".to_string())
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    update
                        .get("security_verdict")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(|| format!("Completed {display}"))
                .chars()
                .take(240)
                .collect();

            let details_text = if details_parts.is_empty() {
                summary_text.clone()
            } else {
                details_parts.join("\n")
            };

            self.send_to(
                SERVER_EVENT_NODE_COMPLETE,
                json!({
                    "node": node,
                    "step_key": step_key,
                    "display_name": display,
                    "result_summary": summary_text,
                    "details": details_text,
                    "expandable": matches!(
                        node,
                        "intake"
                            | "Evidence_SubGraph"
                            | "web_search"
                            | "code_output"
                            | "security_auditor"
                            | "verification_output"
                            | "auto_rollback"
                    ),
                }),
                None,
                None,
            );

            if matches!(
                node,
                "script_runner" | "run_evidence_code" | "verification_runner" | "auto_rollback"
            ) {
                self.send_to(
                    SERVER_EVENT_STATUS_CHANGE,
                    json!({"status": "working"}),
                    None,
                    None,
                );
            }

            // Emit workbench card updates
            let mut st = self.state.lock().await;
            match node {
                "intake" => {
                    if let Some(arr) = update.get("user_facts").and_then(|v| v.as_array()) {
                        for fact in arr {
                            let idx = st.evidence_emitted_count;
                            st.evidence_emitted_count += 1;
                            let txt = fact.as_str().unwrap_or("");
                            self.send_to(
                                SERVER_EVENT_EVIDENCE_UPDATE,
                                json!({
                                    "index": idx,
                                    "category": "user_fact",
                                    "task": "System Fact",
                                    "result_summary": txt,
                                    "code": "",
                                    "raw_output": txt
                                }),
                                None,
                                None,
                            );
                        }
                    }
                }
                "Evidence_SubGraph" => {
                    if let Some(arr) = update.get("collected_evidence").and_then(|v| v.as_array()) {
                        for ev in arr {
                            let idx = st.evidence_emitted_count;
                            st.evidence_emitted_count += 1;
                            self.send_to(
                                SERVER_EVENT_EVIDENCE_UPDATE,
                                json!({
                                    "index": idx,
                                    "category": "evidence",
                                    "task": ev.get("task").and_then(|v| v.as_str()).unwrap_or(""),
                                    "result_summary": ev.get("result_summary").and_then(|v| v.as_str()).unwrap_or(""),
                                    "code": ev.get("code").and_then(|v| v.as_str()).unwrap_or(""),
                                    "raw_output": ev.get("stdout_or_stderr").and_then(|v| v.as_str()).unwrap_or("")
                                }),
                                None,
                                None,
                            );
                        }
                    }
                }
                "web_search" => {
                    if let Some(arr) = update.get("web_search_results").and_then(|v| v.as_array()) {
                        for ws in arr {
                            let idx = st.evidence_emitted_count;
                            st.evidence_emitted_count += 1;
                            let raw = ws.get("result").and_then(|v| v.as_str()).unwrap_or("");
                            let q = ws.get("query").and_then(|v| v.as_str()).unwrap_or("");
                            self.send_to(
                                SERVER_EVENT_EVIDENCE_UPDATE,
                                json!({
                                    "index": idx,
                                    "category": "web_search",
                                    "task": q,
                                    "result_summary": raw.chars().take(300).collect::<String>(),
                                    "code": q,
                                    "raw_output": raw
                                }),
                                None,
                                None,
                            );
                        }
                    }
                }
                "hypothesis_generation" => {
                    if let Some(hyp) = update.get("current_hypothesis").and_then(|v| v.as_str()) {
                        st.current_hyp_index += 1;
                        st.current_hyp_text = hyp.to_string();
                        st.current_sol_index = -1;
                        st.current_sol_text.clear();
                        st.current_script.clear();
                        self.send_to(
                            SERVER_EVENT_HYPOTHESIS_UPDATE,
                            json!({
                                "index": st.current_hyp_index,
                                "text": st.current_hyp_text,
                                "status": "under_process",
                                "solutions": []
                            }),
                            None,
                            None,
                        );
                    }
                }
                "solution_generation" => {
                    if let Some(sol) = update.get("current_solution").and_then(|v| v.as_str()) {
                        st.current_sol_index += 1;
                        st.current_sol_text = sol.to_string();
                        st.current_script.clear();
                        self.send_to(
                            SERVER_EVENT_SOLUTION_UPDATE,
                            json!({
                                "hyp_index": st.current_hyp_index,
                                "sol_index": st.current_sol_index.max(0),
                                "text": st.current_sol_text,
                                "status": "under_process",
                                "script": "",
                                "output": ""
                            }),
                            None,
                            None,
                        );
                    }
                }
                "script_generation" => {
                    if let Some(code) = update.get("ps_code").and_then(|v| v.as_str()) {
                        st.current_script = code.to_string();
                        self.send_to(
                            SERVER_EVENT_SOLUTION_UPDATE,
                            json!({
                                "hyp_index": st.current_hyp_index,
                                "sol_index": st.current_sol_index.max(0),
                                "text": st.current_sol_text,
                                "status": "under_process",
                                "script": st.current_script,
                                "output": ""
                            }),
                            None,
                            None,
                        );
                    }
                }
                "security_auditor" => {
                    if update.get("security_verdict").and_then(|v| v.as_str()) == Some("rejected") {
                        self.send_to(
                            SERVER_EVENT_SOLUTION_UPDATE,
                            json!({
                                "hyp_index": st.current_hyp_index,
                                "sol_index": st.current_sol_index.max(0),
                                "text": st.current_sol_text,
                                "status": "rejected",
                                "script": st.current_script,
                                "output": update.get("security_feedback").and_then(|v| v.as_str()).unwrap_or("Rejected by security audit")
                            }),
                            None,
                            None,
                        );
                    }
                }
                "script_runner" => {
                    if let Some(exec_out) = update.get("execution_output") {
                        let stdout = exec_out.get("stdout").and_then(|v| v.as_str()).unwrap_or("");
                        let stderr = exec_out.get("stderr").and_then(|v| v.as_str()).unwrap_or("");
                        let exit_code = exec_out.get("exit_code").and_then(|v| v.as_i64()).unwrap_or(99);
                        let fatal = exec_out.get("fatal").and_then(|v| v.as_bool()).unwrap_or(false);
                        let succeeded = exit_code == 0 && !fatal;
                        self.send_to(
                            SERVER_EVENT_SOLUTION_UPDATE,
                            json!({
                                "hyp_index": st.current_hyp_index,
                                "sol_index": st.current_sol_index.max(0),
                                "text": st.current_sol_text,
                                "status": if succeeded { "succeeded" } else { "failed" },
                                "script": st.current_script,
                                "output": format!("{stdout}\n{stderr}").trim()
                            }),
                            None,
                            None,
                        );
                    }
                }
                "auto_rollback" => {
                    self.send_to(
                        SERVER_EVENT_HYPOTHESIS_UPDATE,
                        json!({
                            "index": st.current_hyp_index,
                            "text": st.current_hyp_text,
                            "status": "failed",
                            "solutions": []
                        }),
                        None,
                        None,
                    );
                }
                "verification_human_approval" => {
                    if update.get("approved_by_user").and_then(|v| v.as_bool()) == Some(true) {
                        self.send_to(
                            SERVER_EVENT_HYPOTHESIS_UPDATE,
                            json!({
                                "index": st.current_hyp_index.max(0),
                                "text": st.current_hyp_text,
                                "status": "succeeded",
                                "solutions": []
                            }),
                            None,
                            None,
                        );
                    } else if update.get("approved_by_user").and_then(|v| v.as_bool()) == Some(false) {
                        self.send_to(
                            SERVER_EVENT_HYPOTHESIS_UPDATE,
                            json!({
                                "index": st.current_hyp_index.max(0),
                                "text": st.current_hyp_text,
                                "status": "rejected",
                                "solutions": []
                            }),
                            None,
                            None,
                        );
                    }
                }
                _ => {}
            }
            return;
        }

        if event_type == "paused" {
            let pnode = payload.get("node").and_then(|v| v.as_str()).map(|s| s.to_string());
            {
                let mut st = self.state.lock().await;
                st.paused_node = pnode.clone();
                st.current_node = None;
            }
            self.send_to(
                SERVER_EVENT_PAUSED,
                json!({
                    "node": pnode,
                    "reason": payload.get("reason").and_then(|v| v.as_str()).unwrap_or("user_stop_requested"),
                    "disable_resume": payload.get("disable_resume").and_then(|v| v.as_bool()).unwrap_or(false),
                }),
                None,
                None,
            );
            self.send_to(
                SERVER_EVENT_STATUS_CHANGE,
                json!({"status": "waiting_for_user"}),
                None,
                None,
            );
        }
    }

    pub(super) async fn spawn_graph_task(
        self: &Arc<Self>,
        initial_state: Option<TroubleshooterState>,
        thread_id: String,
    ) {
        let srv = Arc::clone(self);
        let handle = tokio::spawn(async move {
            srv.send_to(SERVER_EVENT_STATUS_CHANGE, json!({"status": "working"}), None, None);
            let runner = {
                let rg = srv.runner.lock().await;
                rg.clone()
            };
            let Some(runner) = runner else {
                return;
            };
            let deps = {
                let st = srv.state.lock().await;
                st.runtime_deps.clone()
            };

            let tok_srv = Arc::clone(&srv);
            let tok_tid = thread_id.clone();
            let token_cb: crate::llm_factory::TokenStreamCallback = Arc::new(move |delta| {
                let safe = crate::runner::redact_secrets(&delta, &[]);
                if !safe.is_empty() {
                    tok_srv.send_to(
                        SERVER_EVENT_LLM_TOKEN,
                        json!({"thread_id": tok_tid, "delta": safe}),
                        None,
                        None,
                    );
                }
            });
            let out_srv = Arc::clone(&srv);
            let out_tid = thread_id.clone();
            let chunk_cb: crate::runner::OutputChunkCallback = Arc::new(move |chunk| {
                out_srv.send_to(
                    SERVER_EVENT_COMMAND_OUTPUT_CHUNK,
                    json!({"thread_id": out_tid, "chunk": chunk}),
                    None,
                    None,
                );
            });
            let outcome = match crate::llm_factory::with_token_stream_callback(
                token_cb,
                crate::runner::with_output_chunk_callback(
                    chunk_cb,
                    runner.run(initial_state, &thread_id, &deps, DEFAULT_RECURSION_LIMIT),
                ),
            )
            .await
            {
                Ok(o) => o,
                Err(e) => {
                    srv.send_to(
                        SERVER_EVENT_ERROR,
                        json!({"message": format!("Diagnostic execution failed: {e}")}),
                        None,
                        None,
                    );
                    let _ = srv
                        .db_manager
                        .update_session_status(&thread_id, "paused", None, None);
                    return;
                }
            };

            if outcome.status == "reboot_requested" {
                let next_phase = outcome
                    .final_state
                    .execution_output
                    .as_ref()
                    .and_then(|o| o.get("phase_index"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1) as usize
                    + 1;
                if let Ok(handshake) = initiate_reboot_handshake(
                    &thread_id,
                    next_phase,
                    &srv.db_manager,
                    deps.session_base_dir.as_deref(),
                    Some(&resolve_app_executable()),
                    srv.reboot_dry_run,
                ) {
                    srv.send_to(
                        SERVER_EVENT_REBOOT_REQUIRED,
                        json!({
                            "thread_id": thread_id,
                            "next_phase": next_phase,
                            "task_name": handshake["task_name"],
                            "agent_reboot_initiated": true,
                        }),
                        None,
                        None,
                    );
                }
                return;
            }

            if outcome.status == "paused" {
                match outcome.paused_node.as_deref() {
                    Some("rollback_infeasible_approval") => {
                        srv.send_to(
                            SERVER_EVENT_AGENT_QUESTION,
                            json!({
                                "id": "rollback_infeasible",
                                "text": "Automatic rollback is infeasible for this action. Proceed anyway?",
                                "buttons": ["Yes", "No"]
                            }),
                            None,
                            None,
                        );
                    }
                    Some("hypothesis_limit_hit") => {
                        srv.send_to(
                            SERVER_EVENT_AGENT_QUESTION,
                            json!({
                                "id": "hypothesis_limit_hit",
                                "text": "Maximum hypothesis attempts reached. Would you like to allow 2 more tries or stop the diagnostic session?",
                                "buttons": ["Allow 2 More Tries", "Stop Session"]
                            }),
                            None,
                            None,
                        );
                    }
                    Some("verification_human_approval") => {
                        srv.send_to(
                            SERVER_EVENT_AGENT_QUESTION,
                            json!({
                                "id": "verification_confirm",
                                "text": "Is your problem solved?",
                                "buttons": ["Solved", "Still broken"]
                            }),
                            None,
                            None,
                        );
                    }
                    _ => {}
                }
                return;
            }

            if outcome.status == "completed" {
                let final_s = outcome.final_state;
                let rb_succeeded = final_s
                    .rollback_output
                    .as_ref()
                    .and_then(|o| o.get("succeeded"))
                    .and_then(|v| v.as_bool())
                    == Some(true);
                if rb_succeeded {
                    let _ = srv
                        .db_manager
                        .update_session_status(&thread_id, "archived", None, None);
                    srv.send_to(
                        SERVER_EVENT_SESSION_END,
                        json!({"summary": "Automatic rollback restored system state.", "success": false}),
                        None,
                        None,
                    );
                } else if final_s.paused_node.as_deref() == Some("rollback_failed_report") {
                    let _ = srv
                        .db_manager
                        .update_session_status(&thread_id, "paused", None, None);
                    let steps: Vec<String> = final_s
                        .feedback_by_user
                        .unwrap_or_default()
                        .lines()
                        .map(|s| s.to_string())
                        .collect();
                    srv.send_to(
                        SERVER_EVENT_SESSION_END,
                        json!({
                            "summary": "Rollback failed; manual recovery required.",
                            "success": false,
                            "recovery_steps": steps
                        }),
                        None,
                        None,
                    );
                } else if final_s.problem_resolved && final_s.approved_by_user == Some(true) {
                    let _ = srv
                        .db_manager
                        .update_session_status(&thread_id, "completed", None, None);
                    srv.send_to(
                        SERVER_EVENT_SESSION_END,
                        json!({"summary": "Problem resolved and verified.", "success": true}),
                        None,
                        None,
                    );
                } else if final_s.proceed_without_rollback_approved == Some(false) {
                    let _ = srv
                        .db_manager
                        .update_session_status(&thread_id, "paused", None, None);
                    srv.send_to(
                        SERVER_EVENT_SESSION_END,
                        json!({
                            "summary": "Stopped: No rollback-capable solution was available or approved for this issue.",
                            "success": false
                        }),
                        None,
                        None,
                    );
                } else {
                    let _ = srv
                        .db_manager
                        .update_session_status(&thread_id, "completed", None, None);
                    srv.send_to(
                        SERVER_EVENT_SESSION_END,
                        json!({
                            "summary": "Diagnostic workflow finished.",
                            "success": final_s.problem_resolved
                        }),
                        None,
                        None,
                    );
                }
            }
        });

        let mut st = self.state.lock().await;
        st.graph_task = Some(handle);
    }

    pub(super) async fn build_conversation_handler(&self) -> ConversationHandler {
        let st = self.state.lock().await;
        ConversationHandler::new(
            st.runtime_deps.llm.clone(),
            Some(self.db_manager.clone()),
            self.mock_mode || st.runtime_deps.mock_mode,
        )
    }

    pub(super) fn build_settings_payload(&self) -> Value {
        let cfg = self.db_manager.get_all_config().unwrap_or_default();
        let provider = cfg.get("selected_provider").cloned().unwrap_or_default();
        let mode = cfg
            .get("execution_mode")
            .cloned()
            .unwrap_or_else(|| "cloud".to_string());
        let masked_api = if mode == "cloud" && !provider.is_empty() {
            get_masked_key(&provider)
        } else if mode == "external_local" {
            get_masked_key("external_local")
        } else {
            None
        };
        json!({
            "theme": cfg.get("theme").map(|s| s.as_str()).unwrap_or("black"),
            "approval_mode": cfg.get("approval_mode").map(|s| s.as_str()).unwrap_or("read_auto_write_approval"),
            "execution_mode": mode,
            "selected_provider": provider,
            "selected_model": cfg.get("selected_model").map(|s| s.as_str()).unwrap_or(""),
            "external_endpoint_url": cfg.get("external_endpoint_url").map(|s| s.as_str()).unwrap_or("http://localhost:11434/v1"),
            "web_search_enabled": cfg.get("web_search_enabled").map(|s| s == "true").unwrap_or(true),
            "offline_tier": cfg.get("offline_tier").map(|s| s.as_str()).unwrap_or(""),
            "offline_model_path": cfg.get("offline_model_path").map(|s| s.as_str()).unwrap_or(""),
            "offline_models_dir": cfg.get("offline_models_dir").cloned().unwrap_or_else(|| get_default_models_dir().to_string_lossy().to_string()),
            "terms_accepted": cfg.get("terms_accepted").map(|s| s == "true").unwrap_or(false),
            "terms_accepted_at": cfg.get("terms_accepted_at"),
            "terms_version": cfg.get("terms_version").map(|s| s.as_str()).unwrap_or("1.0"),
            "masked_api_key": masked_api,
            "masked_tavily_key": get_masked_key("tavily"),
        })
    }

    pub(super) async fn resolve_resume_as_node(&self, question_id: &str) -> Option<&'static str> {
        let paused = {
            let st = self.state.lock().await;
            st.paused_node.clone()
        };
        if question_id == "rollback_infeasible"
            || paused.as_deref() == Some("rollback_infeasible_approval")
        {
            Some("rollback_infeasible_approval")
        } else if question_id == "hypothesis_limit_hit"
            || paused.as_deref() == Some("hypothesis_limit_hit")
        {
            Some("hypothesis_generation")
        } else if question_id == "verification_confirm"
            || paused.as_deref() == Some("verification_human_approval")
        {
            Some("verification_human_approval")
        } else {
            None
        }
    }

    pub(super) async fn send_sync_state(&self, thread_id: &str, req_id: Option<String>, target: u64) {
        let checkpoint = self.db_manager.load_checkpoint(thread_id).ok().flatten();
        let state_val = checkpoint
            .as_ref()
            .map(|(s, _)| serde_json::to_value(s).unwrap_or_else(|_| json!({})))
            .unwrap_or_else(|| json!({}));
        let conv = self.build_conversation_handler().await;
        let delta = conv.get_uncommitted_delta(thread_id);
        let history = self
            .db_manager
            .get_conversation_log(thread_id)
            .unwrap_or_default();
        let session = self.db_manager.get_session(thread_id).ok().flatten();

        if let Some((s, _)) = checkpoint {
            let mut st = self.state.lock().await;
            st.current_hyp_index = s.hypothesis_history.len() as i64 - 1;
            st.current_hyp_text = s.current_hypothesis.unwrap_or_default();
            st.current_sol_index = s.solution_history.len() as i64 - 1;
            st.current_sol_text = s.current_solution.unwrap_or_default();
            st.current_script = s.ps_code.unwrap_or_default();
            st.evidence_emitted_count =
                (s.user_facts.len() + s.collected_evidence.len() + s.web_search_results.len())
                    as i64;
        }

        self.send_to(
            SERVER_EVENT_SESSION_STATE_SYNC,
            json!({
                "thread_id": thread_id,
                "session": session,
                "state": state_val,
                "conversation_log": history,
                "uncommitted_delta": delta,
            }),
            req_id,
            Some(target),
        );
    }

    pub(super) async fn start_offline_llama_from_db(
        &self,
        model_path_override: Option<&str>,
        expected_sha_override: Option<&str>,
        preferred_backend_override: Option<&str>,
    ) -> crate::llama_manager::LlamaLaunchResult {
        let hw = detect_hardware(None);
        let manifest_res = self.offline_manifest_manager.afetch_and_verify().await.ok();
        let tier_id = self
            .db_manager
            .get_config("offline_tier", None)
            .ok()
            .flatten()
            .filter(|s| !s.is_empty())
            .or(hw.recommended_offline_tier.clone())
            .unwrap_or_else(|| "vram_4gb".to_string());

        let (ctx_size, extra_args) = manifest_res
            .as_ref()
            .and_then(|mr| self.offline_manifest_manager.get_tier(&mr.manifest, &tier_id))
            .map(|tier| {
                let ctx = tier
                    .get("context")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(8192) as i32;
                let args: Vec<String> = tier
                    .get("server_args")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                (ctx, if args.is_empty() { None } else { Some(args) })
            })
            .unwrap_or((8192, None));

        let mut llama = self.llama_manager.lock().await;
        let model_path = model_path_override
            .map(PathBuf::from)
            .or_else(|| {
                self.db_manager
                    .get_config("offline_model_path", None)
                    .ok()
                    .flatten()
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| llama.models_dir.join("active_model.gguf"));
        let expected_sha = expected_sha_override
            .map(|s| s.to_string())
            .or_else(|| {
                self.db_manager
                    .get_config("offline_model_sha256", None)
                    .ok()
                    .flatten()
            });
        let preferred = preferred_backend_override.unwrap_or(&hw.preferred_backend);

        llama
            .start_with_fallback(
                &model_path,
                preferred,
                None,
                None,
                None,
                expected_sha.as_deref(),
                ctx_size,
                extra_args.as_deref(),
                Duration::from_secs(20),
            )
            .await
    }

    pub async fn aconfigure_llm_from_db(&self) -> Result<()> {
        let mode = self
            .db_manager
            .get_config("execution_mode", None)?
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("FIXAI_EXECUTION_MODE").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| "cloud".to_string());
        let mut model = self
            .db_manager
            .get_config("selected_model", None)?
            .unwrap_or_default();
        let mut provider_id = self
            .db_manager
            .get_config("selected_provider", None)?
            .unwrap_or_default();
        let mut base_url = self
            .db_manager
            .get_config("external_endpoint_url", None)?
            .unwrap_or_default();

        if mode == "cloud" && provider_id.is_empty() {
            provider_id = std::env::var("FIXAI_PROVIDER")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "groq".to_string());
        }
        if mode == "cloud" && provider_id.eq_ignore_ascii_case("groq") {
            if model.is_empty() {
                model = resolve_groq_model();
            }
            if base_url.is_empty() {
                base_url = resolve_groq_base_url();
            }
        }

        if mode == "builtin_offline" {
            let running = self.llama_manager.lock().await.is_running();
            if !running {
                let launch = self.start_offline_llama_from_db(None, None, None).await;
                if !launch.ok {
                    self.send_to(
                        SERVER_EVENT_AGENT_QUESTION,
                        json!({
                            "id": "offline_fallback_failed",
                            "text": format!("Built-in offline engine failed to start: {}", launch.error.unwrap_or_default()),
                            "buttons": launch.ui_actions
                        }),
                        None,
                        None,
                    );
                    return Ok(());
                }
            }
            let (port, api_key) = {
                let llama = self.llama_manager.lock().await;
                (llama.port, llama.api_key.clone().unwrap_or_default())
            };
            let resolved_model = if model.is_empty() {
                "active_model.gguf".to_string()
            } else {
                model
            };
            let client: Arc<dyn ChatClient> = Arc::new(HttpChatClient::from_mode(
                "builtin_offline",
                &resolved_model,
                "",
                &api_key,
                "",
                port,
                0.0,
            )?);
            let mut st = self.state.lock().await;
            st.runtime_deps.llm = Some(client);
            return Ok(());
        }

        if model.is_empty() {
            return Ok(());
        }
        let api_key = if mode == "cloud" && !provider_id.is_empty() {
            resolve_api_key(&provider_id, "")
        } else if mode == "external_local" {
            resolve_api_key("external_local", "")
        } else {
            String::new()
        };
        if mode == "cloud" && api_key.is_empty() {
            return Ok(());
        }
        let client: Arc<dyn ChatClient> = Arc::new(HttpChatClient::from_mode(
            &mode,
            &model,
            &provider_id,
            &api_key,
            &base_url,
            None,
            0.0,
        )?);
        let mut st = self.state.lock().await;
        st.runtime_deps.llm = Some(client);
        Ok(())
    }
}
