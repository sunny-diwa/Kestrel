//! Cross-session episodic memory, stuck-loop oscillation guard, and per-run execution budgets.
//!
//! Provides coding-agent-grade operational primitives natively in Rust with zero extra crates:
//! - `AgentMemoryStore` — SQLite-backed cross-session memory (`known_fix`, `failed_attempt`,
//!   `env_fact`, `user_preference`) with fast lexical recall and secret redaction.
//!   **Security invariant:** Recalled memories are strictly for hypothesis/solution/chat context;
//!   they are NEVER passed into `SecurityAuditorInputs` or the 2nd verify agent.
//! - `LoopGuard` — detects repeated `(node, state_fingerprint)` visits and alternating cycles
//!   (e.g. `A -> B -> A -> B`) so the engine pauses cleanly instead of burning recursion steps.
//! - `RunBudget` — tracks LLM calls, estimated tokens, and wall-clock time per run.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::db::{AgentMemoryRow, DatabaseManager};
use crate::langsmith::redact_langsmith_text;
use crate::state::TroubleshooterState;

tokio::task_local! {
    static ACTIVE_BUDGET: Arc<Mutex<RunBudget>>;
}

/// Run an async future with a live `RunBudget` scoped to the current task.
pub async fn with_run_budget<F: Future>(budget: Arc<Mutex<RunBudget>>, fut: F) -> F::Output {
    ACTIVE_BUDGET.scope(budget, fut).await
}

/// Record LLM request/response byte counts against the active task-local `RunBudget` (if any).
pub fn record_global_llm_usage(input_bytes: usize, output_bytes: usize) {
    let _ = ACTIVE_BUDGET.try_with(|b| {
        if let Ok(mut guard) = b.lock() {
            guard.record_llm_call(input_bytes, output_bytes);
        }
    });
}

/// Check whether the active task-local `RunBudget` (if any) has been exceeded.
pub fn check_global_budget_exceeded() -> Option<String> {
    ACTIVE_BUDGET
        .try_with(|b| b.lock().ok().and_then(|guard| guard.check_exceeded()))
        .ok()
        .flatten()
}

/// Category of persisted cross-session memory item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryKind {
    KnownFix,
    FailedAttempt,
    EnvFact,
    UserPreference,
}

impl MemoryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::KnownFix => "known_fix",
            Self::FailedAttempt => "failed_attempt",
            Self::EnvFact => "env_fact",
            Self::UserPreference => "user_preference",
        }
    }
}

/// Memory record paired with its lexical relevance score (`0.0..`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryMatch {
    pub record: AgentMemoryRow,
    pub score: f64,
}

fn is_stopword(tok: &str) -> bool {
    matches!(
        tok,
        "the" | "and" | "for" | "with" | "from" | "that" | "this" | "have" | "has" | "not"
            | "are" | "was" | "were" | "but" | "into" | "after" | "before" | "about" | "your"
            | "you" | "can" | "will" | "when" | "where" | "what" | "how" | "why" | "try"
    )
}

/// Tokenize text into normalized content keywords for zero-dependency lexical recall.
pub fn tokenize_for_recall(text: &str) -> HashSet<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .filter(|tok| tok.len() >= 3 && !is_stopword(tok))
        .map(|tok| tok.to_string())
        .collect()
}

fn stable_memory_id(kind: MemoryKind, os_name: &str, topic: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(kind.as_str().as_bytes());
    hasher.update(b"|");
    hasher.update(os_name.trim().to_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(topic.trim().to_lowercase().as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("mem-{}", &digest[..16])
}

/// SQLite-backed episodic and semantic memory store across sessions.
#[derive(Debug, Clone, Default)]
pub struct AgentMemoryStore;

impl AgentMemoryStore {
    pub fn new() -> Self {
        Self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn remember(
        &self,
        db: &DatabaseManager,
        kind: MemoryKind,
        os_name: &str,
        topic: &str,
        content: &str,
        tags: Vec<String>,
        source_thread_id: Option<&str>,
    ) -> Result<AgentMemoryRow> {
        let safe_topic: String = redact_langsmith_text(topic.trim(), &[])
            .chars()
            .take(200)
            .collect();
        let safe_content: String = redact_langsmith_text(content.trim(), &[])
            .chars()
            .take(800)
            .collect();
        if safe_topic.is_empty() || safe_content.is_empty() {
            anyhow::bail!("Agent memory topic and content must not be empty.");
        }
        let safe_tags: Vec<String> = tags
            .into_iter()
            .take(16)
            .map(|t| {
                redact_langsmith_text(t.trim(), &[])
                    .chars()
                    .take(64)
                    .collect::<String>()
            })
            .filter(|t| !t.is_empty())
            .collect();
        let safe_os = if os_name.trim().is_empty() {
            std::env::consts::OS.to_string()
        } else {
            os_name.trim().to_string()
        };
        let now_ms = Utc::now().timestamp_millis();
        let row = AgentMemoryRow {
            memory_id: stable_memory_id(kind, &safe_os, &safe_topic),
            kind: kind.as_str().to_string(),
            os_name: safe_os,
            topic: safe_topic,
            content: safe_content,
            tags: safe_tags,
            source_thread_id: source_thread_id.map(|s| s.to_string()),
            hit_count: 0,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        db.upsert_agent_memory(&row)?;
        Ok(row)
    }

    /// Retrieve top relevant memories matching `query` on the given OS using lexical + hit-count scoring.
    pub fn recall(
        &self,
        db: &DatabaseManager,
        query: &str,
        os_name: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MemoryMatch>> {
        let query_tokens = tokenize_for_recall(query);
        if query_tokens.is_empty() {
            return Ok(Vec::new());
        }
        let query_lower = query.trim().to_lowercase();
        let candidates = db.list_agent_memory(os_name, None, 200)?;

        let mut scored = Vec::new();
        for rec in candidates {
            let corpus = format!("{} {} {}", rec.topic, rec.content, rec.tags.join(" "));
            let doc_tokens = tokenize_for_recall(&corpus);
            if doc_tokens.is_empty() {
                continue;
            }
            let overlap = query_tokens.intersection(&doc_tokens).count();
            if overlap == 0 {
                continue;
            }
            let union = query_tokens.union(&doc_tokens).count().max(1);
            let jaccard = overlap as f64 / union as f64;
            let recall_ratio = overlap as f64 / query_tokens.len() as f64;
            let topic_boost = if !rec.topic.is_empty()
                && (query_lower.contains(&rec.topic.to_lowercase())
                    || rec.topic.to_lowercase().contains(&query_lower))
            {
                0.25
            } else {
                0.0
            };
            let hit_boost = ((1.0 + rec.hit_count.max(0) as f64).ln() * 0.05).min(0.2);
            let kind_boost = if rec.kind == MemoryKind::KnownFix.as_str() {
                0.1
            } else if rec.kind == MemoryKind::FailedAttempt.as_str() {
                0.05
            } else {
                0.0
            };
            let score = (0.55 * recall_ratio + 0.35 * jaccard + topic_boost + hit_boost + kind_boost)
                .clamp(0.0, 1.5);
            scored.push(MemoryMatch { record: rec, score });
        }

        scored.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        scored.truncate(limit.max(1));

        for m in &scored {
            let _ = db.bump_agent_memory_hit(&m.record.memory_id);
        }
        Ok(scored)
    }

    /// Format recalled memories into a compact prompt block (never passed to security auditors).
    pub fn format_for_prompt(matches: &[MemoryMatch]) -> String {
        if matches.is_empty() {
            return String::new();
        }
        static TAG_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let re = TAG_RE.get_or_init(|| {
            regex::Regex::new(r"(?i)</episodic_memory>").expect("valid tag regex")
        });
        let mut lines = vec!["<episodic_memory>".to_string()];
        for m in matches {
            let safe_topic = re.replace_all(&m.record.topic, "<\\/episodic_memory>");
            let safe_content = re.replace_all(&m.record.content, "<\\/episodic_memory>");
            lines.push(format!(
                "- [{} | {} | score={:.2}] {}: {}",
                m.record.kind, m.record.os_name, m.score, safe_topic, safe_content
            ));
        }
        lines.push("</episodic_memory>".to_string());
        lines.join("\n")
    }

    /// Record a `known_fix` or `failed_attempt` automatically at the end of a diagnostic session.
    pub fn record_session_outcome(
        &self,
        db: &DatabaseManager,
        state: &TroubleshooterState,
        status: &str,
    ) {
        let topic = state
            .exact_problem
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&state.user_message);
        if topic.trim().is_empty() {
            return;
        }
        let sol = state
            .current_solution
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("(no solution summary recorded)");
        let hyp = state
            .current_hypothesis
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("(unknown hypothesis)");

        let rb_succeeded = state
            .rollback_output
            .as_ref()
            .and_then(|v| v.get("succeeded"))
            .and_then(|b| b.as_bool())
            == Some(true);

        if state.problem_resolved && state.approved_by_user == Some(true) {
            let content = format!("Verified fix (hypothesis: {hyp}): {sol}");
            let _ = self.remember(
                db,
                MemoryKind::KnownFix,
                &state.os_name,
                topic,
                &content,
                vec!["verified".to_string(), status.to_string()],
                Some(&state.thread_id),
            );
        } else if rb_succeeded || status == "failed" {
            let content = format!(
                "Attempt did not resolve issue (status={status}, rollback_succeeded={rb_succeeded}, hypothesis: {hyp}): {sol}"
            );
            let _ = self.remember(
                db,
                MemoryKind::FailedAttempt,
                &state.os_name,
                topic,
                &content,
                vec!["avoid-repeat".to_string(), status.to_string()],
                Some(&state.thread_id),
            );
        }
    }
}

/// Detects unproductive repeated states or alternating node cycles inside `GraphRunner`.
#[derive(Debug, Clone)]
pub struct LoopGuard {
    window: VecDeque<String>,
    max_window: usize,
    max_same_fingerprint: usize,
}

impl Default for LoopGuard {
    fn default() -> Self {
        Self::new(18, 3)
    }
}

impl LoopGuard {
    pub fn new(max_window: usize, max_same_fingerprint: usize) -> Self {
        Self {
            window: VecDeque::with_capacity(max_window),
            max_window: max_window.max(4),
            max_same_fingerprint: max_same_fingerprint.max(2),
        }
    }

    fn fingerprint(node: &str, state: &TroubleshooterState) -> String {
        let mut hasher = Sha256::new();
        hasher.update(node.as_bytes());
        hasher.update(b"|");
        hasher.update(state.current_hypothesis.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"|");
        hasher.update(state.current_solution.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"|");
        hasher.update(state.security_verdict.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"|");
        hasher.update(state.collected_evidence.len().to_string().as_bytes());
        let digest = hex::encode(hasher.finalize());
        format!("{node}:{}", &digest[..12])
    }

    /// Observe the current `(node, state)` transition; returns `Some(reason)` if stuck in a loop.
    pub fn observe(&mut self, node: &str, state: &TroubleshooterState) -> Option<String> {
        let fp = Self::fingerprint(node, state);
        if self.window.len() >= self.max_window {
            self.window.pop_front();
        }
        self.window.push_back(fp.clone());

        let count = self.window.iter().filter(|entry| *entry == &fp).count();
        if count >= self.max_same_fingerprint {
            return Some(format!(
                "Stuck loop detected: node '{node}' repeated with identical state {count} times."
            ));
        }

        // Detect exact alternating cycle of length 2 or 3 repeated consecutively (e.g. A B A B).
        let n = self.window.len();
        for cycle_len in [2usize, 3usize] {
            if n >= cycle_len * 3 {
                let mut matched = true;
                for i in 0..cycle_len {
                    let a = &self.window[n - 1 - i];
                    let b = &self.window[n - 1 - i - cycle_len];
                    let c = &self.window[n - 1 - i - 2 * cycle_len];
                    if a != b || b != c {
                        matched = false;
                        break;
                    }
                }
                if matched {
                    return Some(format!(
                        "Oscillating cycle of length {cycle_len} detected ending at node '{node}'."
                    ));
                }
            }
        }
        None
    }
}

/// Tracks per-run LLM call, estimated token, and wall-clock budgets to prevent runaway loops.
#[derive(Debug, Clone)]
pub struct RunBudget {
    pub max_llm_calls: usize,
    pub max_estimated_tokens: usize,
    pub max_wall_time: Duration,
    pub llm_calls: usize,
    pub estimated_tokens: usize,
    started_at: Instant,
}

impl Default for RunBudget {
    fn default() -> Self {
        Self::new(40, 120_000, Duration::from_secs(900))
    }
}

impl RunBudget {
    pub fn new(max_llm_calls: usize, max_estimated_tokens: usize, max_wall_time: Duration) -> Self {
        Self {
            max_llm_calls: max_llm_calls.max(1),
            max_estimated_tokens: max_estimated_tokens.max(1),
            max_wall_time,
            llm_calls: 0,
            estimated_tokens: 0,
            started_at: Instant::now(),
        }
    }

    pub fn record_llm_call(&mut self, input_bytes: usize, output_bytes: usize) {
        self.llm_calls = self.llm_calls.saturating_add(1);
        let tokens = (input_bytes + 3) / 4 + (output_bytes + 3) / 4;
        self.estimated_tokens = self.estimated_tokens.saturating_add(tokens);
    }

    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    pub fn check_exceeded(&self) -> Option<String> {
        if self.llm_calls > self.max_llm_calls {
            return Some(format!(
                "Run budget exceeded: LLM calls {} > max {}",
                self.llm_calls, self.max_llm_calls
            ));
        }
        if self.estimated_tokens > self.max_estimated_tokens {
            return Some(format!(
                "Run budget exceeded: estimated tokens {} > max {}",
                self.estimated_tokens, self.max_estimated_tokens
            ));
        }
        if self.started_at.elapsed() > self.max_wall_time {
            return Some(format!(
                "Run budget exceeded: elapsed {:?} > max {:?}",
                self.started_at.elapsed(),
                self.max_wall_time
            ));
        }
        None
    }
}
