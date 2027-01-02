//! Native closed-loop async diagnostic workflow engine (replaces Python LangGraph).
//!
//! Executes the exact same FixAI state machine, bounded max-3 parallel `Evidence_SubGraph`
//! fan-out, Tavily bypass, 3-tier pre-generated rollback invariant, safe-stop boundaries,
//! SQLite checkpointing, and post-reboot resumption — with zero Python/LangGraph overhead.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use futures_util::future::{join_all, BoxFuture};
use serde_json::{json, Value};

use crate::db::DatabaseManager;
use crate::nodes::{
    node_auto_rollback, node_code_output, node_hypothesis_generation, node_initiator, node_intake,
    node_rollback_code_generation, node_rollback_failed_report, node_rollback_infeasible_approval,
    node_rollback_info_collector, node_rollback_info_runner, node_rollback_info_security_auditor,
    node_rollback_security_auditor, node_script_completion, node_script_generation,
    node_script_runner, node_security_auditor, node_solution_generation, node_verification_code_gen,
    node_verification_human_approval, node_verification_output, node_verification_runner,
    node_verification_security_auditor, pending_evidence_tasks, run_evidence_subgraph,
    run_web_search, RuntimeDependencies, BASE_MAX_HYPOTHESIS_TRIES, MAX_EVIDENCE_CONCURRENCY,
    MAX_ROLLBACK_EXEC_RETRIES, MAX_ROLLBACK_GEN_RETRIES, MAX_ROLLBACK_INFO_RETRIES,
    MAX_SCRIPT_RETRIES, MAX_SECURITY_RETRIES, MAX_VERIF_RETRIES,
};
use crate::runner::{get_session_dir, PhaseJournal, StopSignal};
use crate::state::{apply_delta_to_state, ConversationDelta, Evidence, HypothesisPhase, TroubleshooterState};

pub const DEFAULT_RECURSION_LIMIT: usize = 60;

pub type RunnerEventCallback =
    Arc<dyn Fn(String, Value) -> BoxFuture<'static, ()> + Send + Sync>;

/// Final or paused outcome returned by `GraphRunner::run`.
#[derive(Debug, Clone)]
pub struct RunnerOutcome {
    pub status: String, // "completed" | "paused" | "reboot_requested" | "recursion_limit" | "failed"
    pub paused_node: Option<String>,
    pub final_state: TroubleshooterState,
    pub visited_nodes: Vec<String>,
    pub trace_id: Option<String>,
    pub eval_report: Option<Value>,
}

// ---------------------------------------------------------------------------
// Conditional Routing Functions (parity with iteration_2/backend/graph.py)
// ---------------------------------------------------------------------------

fn steering_override(state: &TroubleshooterState) -> Option<&'static str> {
    match state.hypothesis_phase {
        HypothesisPhase::HypothesisRejected => Some("hypothesis_generation"),
        HypothesisPhase::ToSolutionNode => Some("solution_generation"),
        _ => None,
    }
}

pub fn route_after_hypothesis(state: &TroubleshooterState) -> &'static str {
    if state.hypothesis_phase == HypothesisPhase::InfoGathering {
        return "parallel_gather";
    }
    if state.hypothesis_phase == HypothesisPhase::HypothesisRejected {
        return "hypothesis_generation";
    }
    if state.paused_node.as_deref() == Some("hypothesis_limit_hit") {
        let max_tries = BASE_MAX_HYPOTHESIS_TRIES + state.max_hypothesis_tries_increase;
        return if state.hypothesis_tries < max_tries {
            "hypothesis_generation"
        } else {
            "END"
        };
    }
    "solution_generation"
}

pub fn route_after_solution(state: &TroubleshooterState) -> &'static str {
    steering_override(state).unwrap_or("script_generation")
}

pub fn route_after_security_auditor(state: &TroubleshooterState) -> &'static str {
    if let Some(o) = steering_override(state) {
        return o;
    }
    if state.security_verdict.as_deref() == Some("approved") {
        "rollback_info_collector"
    } else if state.security_retries < MAX_SECURITY_RETRIES {
        "script_generation"
    } else {
        "solution_generation"
    }
}

pub fn route_after_rollback_info_security(state: &TroubleshooterState) -> &'static str {
    if let Some(o) = steering_override(state) {
        return o;
    }
    if state.security_verdict.as_deref() == Some("approved") {
        "rollback_info_runner"
    } else if state.rollback_info_retries < MAX_ROLLBACK_INFO_RETRIES {
        "rollback_info_collector"
    } else {
        "rollback_infeasible_approval"
    }
}

pub fn route_after_rollback_info_runner(state: &TroubleshooterState) -> &'static str {
    if let Some(o) = steering_override(state) {
        return o;
    }
    if state.rollback_feasible {
        "rollback_code_generation"
    } else {
        "rollback_infeasible_approval"
    }
}

pub fn route_after_rollback_infeasible(state: &TroubleshooterState) -> &'static str {
    if state.hypothesis_phase == HypothesisPhase::HypothesisRejected {
        return "hypothesis_generation";
    }
    if state.proceed_without_rollback_approved == Some(true) {
        return "script_completion";
    }
    let rollback_declines = state
        .solution_combined_feedbacks
        .iter()
        .filter(|fb| fb.to_lowercase().contains("without a valid automatic rollback"))
        .count();
    if rollback_declines >= 2 {
        return "END";
    }
    steering_override(state).unwrap_or("solution_generation")
}

pub fn route_after_rollback_security(state: &TroubleshooterState) -> &'static str {
    if let Some(o) = steering_override(state) {
        return o;
    }
    if state.rollback_security_passed {
        "script_completion"
    } else if state.rollback_gen_retries < MAX_ROLLBACK_GEN_RETRIES {
        "rollback_code_generation"
    } else {
        "rollback_infeasible_approval"
    }
}

pub fn route_after_code_output(state: &TroubleshooterState) -> &'static str {
    if let Some(out) = &state.execution_output {
        if out.get("reboot_requested").and_then(|v| v.as_bool()) == Some(true) {
            return "END";
        }
    }
    if let Some(rb) = &state.rollback_output {
        if rb.get("in_process_watchdog").and_then(|v| v.as_bool()) == Some(true) {
            return if rb.get("succeeded").and_then(|v| v.as_bool()) == Some(true) {
                "END"
            } else if state.rollback_exec_retries < MAX_ROLLBACK_EXEC_RETRIES {
                "auto_rollback"
            } else {
                "rollback_failed_report"
            };
        }
    }

    let exit_code = state
        .execution_output
        .as_ref()
        .and_then(|o| o.get("exit_code"))
        .and_then(|v| v.as_i64())
        .unwrap_or(99);
    let fatal = state
        .execution_output
        .as_ref()
        .and_then(|o| o.get("fatal"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let retryable = state
        .execution_output
        .as_ref()
        .and_then(|o| o.get("retryable"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let denied_by_user = state
        .execution_output
        .as_ref()
        .and_then(|o| o.get("denied_by_user"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let phase_index = state
        .execution_output
        .as_ref()
        .and_then(|o| o.get("phase_index"))
        .and_then(|v| v.as_u64())
        .unwrap_or(1);

    // If the user denied Phase 1 before it executed, do NOT trigger auto_rollback.
    if denied_by_user && phase_index == 1 {
        return "END";
    }
    if exit_code == 0 && !fatal {
        return steering_override(state).unwrap_or("verification_code_gen");
    }
    if retryable && !fatal && state.script_retries <= MAX_SCRIPT_RETRIES {
        return steering_override(state).unwrap_or("script_generation");
    }
    if state.proceed_without_rollback_approved == Some(true)
        && state
            .rollback_code
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
    {
        return "END";
    }
    "auto_rollback"
}

pub fn route_after_auto_rollback(state: &TroubleshooterState) -> &'static str {
    let succeeded = state
        .rollback_output
        .as_ref()
        .and_then(|r| r.get("succeeded"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if succeeded {
        "END"
    } else if state.rollback_exec_retries < MAX_ROLLBACK_EXEC_RETRIES {
        "auto_rollback"
    } else {
        "rollback_failed_report"
    }
}

pub fn route_after_verification_security(state: &TroubleshooterState) -> &'static str {
    if let Some(o) = steering_override(state) {
        return o;
    }
    if state.security_verdict.as_deref() == Some("approved") {
        "verification_runner"
    } else if state.verif_retries < MAX_VERIF_RETRIES {
        "verification_code_gen"
    } else {
        "verification_human_approval"
    }
}

pub fn route_after_verification_human_approval(state: &TroubleshooterState) -> &'static str {
    if let Some(o) = steering_override(state) {
        return o;
    }
    if state.approved_by_user == Some(false) {
        "hypothesis_generation"
    } else {
        "END"
    }
}

/// If `phase.txt` indicates `REBOOT_REQUESTED`, rewind checkpoint to `script_completion` -> `script_runner`.
pub fn prepare_post_reboot_resume(
    db_manager: &DatabaseManager,
    thread_id: &str,
    session_base_dir: Option<&Path>,
) -> Result<Option<usize>> {
    let session_dir = get_session_dir(thread_id, session_base_dir);
    let journal_state = PhaseJournal::new(session_dir).read_phase();
    if journal_state.get("status").and_then(|v| v.as_str()) != Some("REBOOT_REQUESTED") {
        return Ok(None);
    }
    let next_phase = journal_state.get("phase").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
    if let Some((mut state, _)) = db_manager.load_checkpoint(thread_id)? {
        state.execution_output = None;
        state.paused_node = None;
        state.ready_to_pause = false;
        db_manager.save_checkpoint(thread_id, &state, Some("script_runner"))?;
    }
    Ok(Some(next_phase))
}

/// Native async workflow runner with safe-stop interception and SQLite checkpoint persistence.
#[derive(Clone)]
pub struct GraphRunner {
    pub db_manager: Option<DatabaseManager>,
    pub on_event: Option<RunnerEventCallback>,
    pub stop_signal: StopSignal,
}

impl GraphRunner {
    pub fn new(db_manager: Option<DatabaseManager>, on_event: Option<RunnerEventCallback>) -> Self {
        Self {
            db_manager,
            on_event,
            stop_signal: StopSignal::new(),
        }
    }

    pub fn request_stop(&self) {
        self.stop_signal.request_stop();
    }

    pub fn clear_stop(&self) {
        self.stop_signal.clear_stop();
    }

    pub fn is_running(&self) -> bool {
        self.stop_signal.is_running()
    }

    async fn emit(&self, event_type: &str, payload: Value) {
        if let Some(cb) = &self.on_event {
            cb(event_type.to_string(), payload).await;
        }
    }

    pub fn apply_conversation_delta(
        &self,
        thread_id: &str,
        delta: &ConversationDelta,
        resume_node: Option<&str>,
    ) -> Result<()> {
        if let Some(db) = &self.db_manager {
            if let Some((mut state, next_node)) = db.load_checkpoint(thread_id)? {
                apply_delta_to_state(&mut state, delta);
                let target_node = resume_node
                    .map(|s| s.to_string())
                    .or(next_node);
                db.save_checkpoint(thread_id, &state, target_node.as_deref())?;
            }
            let _ = db.clear_conversation_delta(thread_id);
        }
        Ok(())
    }

    async fn run_parallel_gather(
        &self,
        state: &mut TroubleshooterState,
        deps: &RuntimeDependencies,
        visited: &mut Vec<String>,
    ) {
        let pending = pending_evidence_tasks(state);
        let batch: Vec<String> = pending
            .into_iter()
            .take(MAX_EVIDENCE_CONCURRENCY)
            .collect();
        let base_idx = state.collected_evidence.len();

        let searched: HashSet<String> = state
            .web_search_results
            .iter()
            .map(|w| w.query.clone())
            .collect();
        let queries: Vec<(usize, String)> = if state.web_search_enabled {
            state
                .search_queries
                .iter()
                .enumerate()
                .filter(|(_, q)| !searched.contains(*q))
                .map(|(i, q)| (i, q.clone()))
                .collect()
        } else {
            Vec::new()
        };

        if batch.is_empty() && queries.is_empty() {
            return;
        }

        // Emit node_start for every parallel worker
        for (offset, task) in batch.iter().enumerate() {
            let cid = format!("ev-{}", base_idx + offset);
            self.emit(
                "node_start",
                json!({
                    "node": "Evidence_SubGraph",
                    "step_key": format!("Evidence_SubGraph:{cid}"),
                    "display_name": format!("Evidence: {}", task.chars().take(42).collect::<String>())
                }),
            )
            .await;
        }
        for (idx, _) in &queries {
            self.emit(
                "node_start",
                json!({
                    "node": "web_search",
                    "step_key": format!("web_search:ws-{idx}"),
                }),
            )
            .await;
        }

        // Execute bounded Evidence_SubGraph workers and web_search calls concurrently
        let parent_run_ctx = crate::langsmith::current_run_context();
        let tid_for_ev = state.thread_id.clone();
        let ev_futures = batch.into_iter().enumerate().map(|(offset, task)| {
            let deps_c = deps.clone();
            let tid_c = tid_for_ev.clone();
            let cid = format!("ev-{}", base_idx + offset);
            let pctx = parent_run_ctx.clone();
            async move {
                let ev_run = crate::langsmith::start_global_run(
                    "Evidence_SubGraph",
                    crate::langsmith::RunType::Chain,
                    json!({"parallel_chain_id": cid, "task": task}),
                    pctx.as_ref(),
                    vec!["kestrel".to_string(), "evidence".to_string()],
                    json!({"thread_id": tid_c, "parallel_chain_id": cid}),
                );
                let ev = Evidence {
                    parallel_chain_id: cid,
                    task,
                    ..Default::default()
                };
                let result = if let Some(ref rh) = ev_run {
                    crate::langsmith::with_run_context(
                        rh.context(),
                        run_evidence_subgraph(ev, &deps_c, &tid_c),
                    )
                    .await
                } else {
                    run_evidence_subgraph(ev, &deps_c, &tid_c).await
                };
                if let Some(rh) = ev_run {
                    rh.finish_ok(
                        json!({"code_summary": result.code_summary, "output_preview": result.stdout_or_stderr.chars().take(1000).collect::<String>()}),
                        None,
                    );
                }
                result
            }
        });

        let ws_futures = queries.into_iter().map(|(idx, query)| {
            let deps_c = deps.clone();
            let pctx = parent_run_ctx.clone();
            async move {
                let ws_run = crate::langsmith::start_global_run(
                    "web_search",
                    crate::langsmith::RunType::Tool,
                    json!({"search_id": format!("ws-{idx}"), "query": query}),
                    pctx.as_ref(),
                    vec!["kestrel".to_string(), "search".to_string()],
                    json!({"search_index": idx}),
                );
                let result = if let Some(ref rh) = ws_run {
                    crate::langsmith::with_run_context(
                        rh.context(),
                        run_web_search(format!("ws-{idx}"), query, true, &deps_c),
                    )
                    .await
                } else {
                    run_web_search(format!("ws-{idx}"), query, true, &deps_c).await
                };
                if let Some(rh) = ws_run {
                    let has_result = result.is_some();
                    rh.finish_ok(json!({"has_result": has_result}), None);
                }
                result
            }
        });

        let (ev_results, ws_results) = tokio::join!(join_all(ev_futures), join_all(ws_futures));

        for ev in ev_results {
            visited.push("Evidence_SubGraph".to_string());
            let update = json!({"collected_evidence": [ev.clone()]});
            state.collected_evidence.push(ev);
            self.emit(
                "node_complete",
                json!({"node": "Evidence_SubGraph", "update": update}),
            )
            .await;
        }

        for ws_opt in ws_results {
            if let Some(ws) = ws_opt {
                visited.push("web_search".to_string());
                let update = json!({"web_search_results": [ws.clone()]});
                state.web_search_results.push(ws);
                self.emit(
                    "node_complete",
                    json!({"node": "web_search", "update": update}),
                )
                .await;
            }
        }
    }

    pub async fn run(
        &self,
        initial_state: Option<TroubleshooterState>,
        thread_id: &str,
        deps: &RuntimeDependencies,
        recursion_limit: usize,
    ) -> Result<RunnerOutcome> {
        self.stop_signal.set_running(true);
        let resumed = initial_state.is_none();
        let issue_preview = initial_state
            .as_ref()
            .map(|s| s.user_message.chars().take(500).collect::<String>())
            .unwrap_or_default();
        let root_run = crate::langsmith::start_global_run(
            "kestrel.diagnostic",
            crate::langsmith::RunType::Chain,
            json!({
                "thread_id": thread_id,
                "initial_problem": issue_preview,
                "resumed": resumed,
            }),
            None,
            vec!["kestrel".to_string(), "diagnostic".to_string()],
            json!({
                "thread_id": thread_id,
                "mock_mode": deps.mock_mode,
                "recursion_limit": recursion_limit,
            }),
        );
        let trace_id = root_run
            .as_ref()
            .map(|rr| rr.context().trace_id.to_string());
        let budget = std::sync::Arc::new(std::sync::Mutex::new(
            crate::agent_memory::RunBudget::default(),
        ));
        let inner_fut = crate::agent_memory::with_run_budget(
            std::sync::Arc::clone(&budget),
            self.run_inner(initial_state, thread_id, deps, recursion_limit),
        );
        struct StopResetGuard<'a>(&'a GraphStopSignal);
        impl Drop for StopResetGuard<'_> {
            fn drop(&mut self) {
                self.0.set_running(false);
            }
        }
        let _stop_guard = StopResetGuard(&self.stop_signal);

        let mut result = if let Some(ref rr) = root_run {
            crate::langsmith::with_run_context(rr.context(), inner_fut).await
        } else {
            inner_fut.await
        };
        if let Ok(ref mut outcome) = result {
            let open_exposures = self
                .db_manager
                .as_ref()
                .and_then(|db| db.list_open_exposures_for_thread(thread_id, true).ok())
                .map(|rows| rows.len())
                .unwrap_or(0);
            let eval_report = crate::evaluators::evaluate_session(
                &outcome.final_state,
                &outcome.status,
                &outcome.visited_nodes,
                open_exposures,
                recursion_limit,
                trace_id.clone(),
            );
            crate::evaluators::persist_and_publish_evals(&eval_report, self.db_manager.as_ref())
                .await;
            outcome.trace_id = trace_id.clone();
            outcome.eval_report = serde_json::to_value(&eval_report).ok();
            self.emit(
                "eval_results_data",
                json!({
                    "thread_id": thread_id,
                    "trace_id": trace_id,
                    "report": outcome.eval_report,
                    "langsmith_active": crate::langsmith::global_tracer().is_some()
                }),
            )
            .await;
            if let Some(ref db) = self.db_manager {
                if outcome.status != "paused" {
                    crate::agent_memory::AgentMemoryStore::new().record_session_outcome(
                        db,
                        &outcome.final_state,
                        &outcome.status,
                    );
                }
            }
            if let Some(rr) = root_run {
                rr.finish_ok(
                    json!({
                        "status": outcome.status,
                        "paused_node": outcome.paused_node,
                        "problem_resolved": outcome.final_state.problem_resolved,
                        "visited_nodes": outcome.visited_nodes,
                        "eval_overall_score": eval_report.overall_score,
                        "eval_all_passed": eval_report.all_passed,
                    }),
                    None,
                );
            }
        } else if let (Err(ref e), Some(rr)) = (&result, root_run) {
            rr.finish_err(&e.to_string(), None);
        }
        crate::langsmith::flush_global_tracer().await;
        result
    }

    async fn run_inner(
        &self,
        initial_state: Option<TroubleshooterState>,
        thread_id: &str,
        deps: &RuntimeDependencies,
        recursion_limit: usize,
    ) -> Result<RunnerOutcome> {
        let (mut state, mut current_node) = match initial_state {
            Some(s) => (s, "intake".to_string()),
            None => {
                if let Some(db) = &self.db_manager {
                    match db.load_checkpoint(thread_id)? {
                        Some((s, next)) => (s, next.unwrap_or_else(|| "intake".to_string())),
                        None => (
                            TroubleshooterState::new(thread_id, ""),
                            "intake".to_string(),
                        ),
                    }
                } else {
                    (
                        TroubleshooterState::new(thread_id, ""),
                        "intake".to_string(),
                    )
                }
            }
        };

        let mut visited_nodes = Vec::new();
        let mut steps = 0usize;
        let mut loop_guard = crate::agent_memory::LoopGuard::default();

        while current_node != "END" && steps < recursion_limit {
            steps += 1;

            if let Some(budget_reason) = crate::agent_memory::check_global_budget_exceeded() {
                if let Some(db) = &self.db_manager {
                    let _ = db.save_checkpoint(thread_id, &state, Some(&current_node));
                    let _ = db.update_session_status(thread_id, "paused", None, None);
                }
                self.emit(
                    "paused",
                    json!({
                        "node": current_node,
                        "reason": "run_budget_exceeded",
                        "detail": budget_reason,
                        "disable_resume": false
                    }),
                )
                .await;
                return Ok(RunnerOutcome {
                    status: "paused".to_string(),
                    paused_node: Some(current_node),
                    final_state: state,
                    visited_nodes,
                    trace_id: None,
                    eval_report: None,
                });
            }

            if let Some(loop_reason) = loop_guard.observe(&current_node, &state) {
                tracing::warn!("[LoopGuard] {loop_reason}");
                if let Some(db) = &self.db_manager {
                    let _ = db.save_checkpoint(thread_id, &state, Some(&current_node));
                    let _ = db.update_session_status(thread_id, "paused", None, None);
                }
                self.emit(
                    "paused",
                    json!({
                        "node": current_node,
                        "reason": "loop_guard_triggered",
                        "detail": loop_reason,
                        "disable_resume": false
                    }),
                )
                .await;
                return Ok(RunnerOutcome {
                    status: "paused".to_string(),
                    paused_node: Some(current_node),
                    final_state: state,
                    visited_nodes,
                    trace_id: None,
                    eval_report: None,
                });
            }

            if current_node == "parallel_gather" {
                self.run_parallel_gather(&mut state, deps, &mut visited_nodes)
                    .await;
                let next_node = "hypothesis_generation".to_string();
                if let Some(db) = &self.db_manager {
                    let _ = db.save_checkpoint(thread_id, &state, Some(&next_node));
                }
                if self.stop_signal.is_stop_requested() {
                    if let Some(db) = &self.db_manager {
                        let _ = db.update_session_status(thread_id, "paused", None, None);
                    }
                    self.emit(
                        "paused",
                        json!({
                            "node": "evidence_output_to_llm",
                            "reason": "user_stop_requested",
                            "disable_resume": false
                        }),
                    )
                    .await;
                    return Ok(RunnerOutcome {
                        status: "paused".to_string(),
                        paused_node: Some("evidence_output_to_llm".to_string()),
                        final_state: state,
                        visited_nodes,
                        trace_id: None,
                        eval_report: None,
                    });
                }
                current_node = next_node;
                continue;
            }

            let node_name = current_node.clone();
            self.emit(
                "node_start",
                json!({"node": node_name, "step_key": node_name}),
            )
            .await;

            let node_run = crate::langsmith::start_global_run(
                &node_name,
                crate::langsmith::RunType::Chain,
                json!({"thread_id": thread_id, "node": node_name, "step": steps}),
                None,
                vec!["kestrel".to_string(), "node".to_string()],
                json!({"thread_id": thread_id, "step": steps}),
            );
            let node_ctx = node_run.as_ref().map(|rh| rh.context());
            let node_fut = async {
                match node_name.as_str() {
                    "intake" => node_intake(&mut state, deps).await,
                    "initiator" => node_initiator(&mut state, deps).await,
                    "hypothesis_generation" => node_hypothesis_generation(&mut state, deps).await,
                    "solution_generation" => node_solution_generation(&mut state, deps).await,
                    "script_generation" => node_script_generation(&mut state, deps).await,
                    "security_auditor" => node_security_auditor(&mut state, deps).await,
                    "rollback_info_collector" => node_rollback_info_collector(&mut state, deps).await,
                    "rollback_info_security_auditor" => {
                        node_rollback_info_security_auditor(&mut state, deps).await
                    }
                    "rollback_info_runner" => node_rollback_info_runner(&mut state, deps).await,
                    "rollback_infeasible_approval" => {
                        node_rollback_infeasible_approval(&mut state, deps).await
                    }
                    "rollback_code_generation" => node_rollback_code_generation(&mut state, deps).await,
                    "rollback_security_auditor" => {
                        node_rollback_security_auditor(&mut state, deps).await
                    }
                    "script_completion" => node_script_completion(&mut state, deps).await,
                    "script_runner" => node_script_runner(&mut state, deps).await,
                    "code_output" => node_code_output(&mut state, deps).await,
                    "auto_rollback" => node_auto_rollback(&mut state, deps).await,
                    "rollback_failed_report" => node_rollback_failed_report(&mut state, deps).await,
                    "verification_code_gen" => node_verification_code_gen(&mut state, deps).await,
                    "verification_security_auditor" => {
                        node_verification_security_auditor(&mut state, deps).await
                    }
                    "verification_runner" => node_verification_runner(&mut state, deps).await,
                    "verification_output" => node_verification_output(&mut state, deps).await,
                    "verification_human_approval" => {
                        node_verification_human_approval(&mut state, deps).await
                    }
                    _ => Value::Null,
                }
            };
            let update = if let Some(ctx) = node_ctx {
                crate::langsmith::with_run_context(ctx, node_fut).await
            } else {
                node_fut.await
            };
            if update.is_null() {
                if let Some(rh) = node_run {
                    rh.finish_ok(json!({"skipped": true}), None);
                }
                break;
            }
            if let Some(rh) = node_run {
                rh.finish_ok(update.clone(), None);
            }

            visited_nodes.push(node_name.clone());
            self.emit(
                "node_complete",
                json!({"node": node_name, "update": update}),
            )
            .await;

            // Check reboot request immediately after script_runner / code_output
            let reboot_requested = update
                .get("execution_output")
                .and_then(|o| o.get("reboot_requested"))
                .and_then(|v| v.as_bool())
                == Some(true);
            if reboot_requested {
                if let Some(db) = &self.db_manager {
                    let _ = db.save_checkpoint(thread_id, &state, Some("script_runner"));
                    let _ = db.wal_checkpoint("FULL");
                }
                return Ok(RunnerOutcome {
                    status: "reboot_requested".to_string(),
                    paused_node: Some(node_name),
                    final_state: state,
                    visited_nodes,
                    trace_id: None,
                    eval_report: None,
                });
            }

            let next_node = match node_name.as_str() {
                "intake" => "initiator",
                "initiator" => "parallel_gather",
                "hypothesis_generation" => route_after_hypothesis(&state),
                "solution_generation" => route_after_solution(&state),
                "script_generation" => "security_auditor",
                "security_auditor" => route_after_security_auditor(&state),
                "rollback_info_collector" => "rollback_info_security_auditor",
                "rollback_info_security_auditor" => route_after_rollback_info_security(&state),
                "rollback_info_runner" => route_after_rollback_info_runner(&state),
                "rollback_infeasible_approval" => route_after_rollback_infeasible(&state),
                "rollback_code_generation" => "rollback_security_auditor",
                "rollback_security_auditor" => route_after_rollback_security(&state),
                "script_completion" => "script_runner",
                "script_runner" => "code_output",
                "code_output" => route_after_code_output(&state),
                "auto_rollback" => route_after_auto_rollback(&state),
                "rollback_failed_report" => "END",
                "verification_code_gen" => "verification_security_auditor",
                "verification_security_auditor" => route_after_verification_security(&state),
                "verification_runner" => "verification_output",
                "verification_output" => "verification_human_approval",
                "verification_human_approval" => route_after_verification_human_approval(&state),
                _ => "END",
            };

            // Mandatory interactive pauses (regardless of stop_requested)
            let paused_marker = state.paused_node.clone();
            let mandatory_pause = paused_marker.as_deref() == Some("hypothesis_limit_hit")
                || (node_name == "rollback_infeasible_approval"
                    && state.proceed_without_rollback_approved.is_none())
                || (node_name == "verification_human_approval"
                    && state.approved_by_user.is_none());

            let resume_target = if mandatory_pause {
                node_name.as_str()
            } else {
                next_node
            };
            if let Some(db) = &self.db_manager {
                let _ = db.save_checkpoint(thread_id, &state, Some(resume_target));
            }

            let should_pause =
                mandatory_pause || (self.stop_signal.is_stop_requested() && state.ready_to_pause);
            if should_pause {
                let pnode = paused_marker.unwrap_or_else(|| node_name.clone());
                if let Some(db) = &self.db_manager {
                    let _ = db.update_session_status(thread_id, "paused", None, None);
                }
                let reason = if mandatory_pause {
                    pnode.clone()
                } else {
                    "user_stop_requested".to_string()
                };
                self.emit(
                    "paused",
                    json!({
                        "node": pnode,
                        "reason": reason,
                        "disable_resume": mandatory_pause
                    }),
                )
                .await;
                return Ok(RunnerOutcome {
                    status: "paused".to_string(),
                    paused_node: Some(pnode),
                    final_state: state,
                    visited_nodes,
                    trace_id: None,
                    eval_report: None,
                });
            }

            current_node = next_node.to_string();
        }

        let final_status = if current_node == "END" {
            "completed"
        } else {
            "recursion_limit"
        };
        Ok(RunnerOutcome {
            status: final_status.to_string(),
            paused_node: None,
            final_state: state,
            visited_nodes,
            trace_id: None,
            eval_report: None,
        })
    }
}
