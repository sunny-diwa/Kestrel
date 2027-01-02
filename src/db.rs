//! Unified SQLite database manager for FixAI (`%LOCALAPPDATA%\FixAI\fixai.db`).
//!
//! Enforces WAL mode (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000`),
//! single-active-session locking (`idx_single_active`), crash-lock reconciliation, and native
//! JSON graph checkpoint persistence (`graph_checkpoints`).
//!
//! Uses a single persistent mutex-guarded connection rather than reopening the file per query,
//! avoiding Python `sqlite3` open/close overhead and minimizing latency.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{bail, Context, Result};
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::state::TroubleshooterState;

pub const VALID_SESSION_STATUSES: &[&str] = &["active", "paused", "completed", "archived"];

/// Returned when attempting to start a new session while an active session exists.
#[derive(Debug, Clone, Error)]
#[error("An active session already exists (thread_id={}). Resume or reconcile it before starting a new session.", active_session.thread_id)]
pub struct ActiveSessionConflictError {
    pub active_session: SessionRecord,
}

/// Typed representation of a row in `chat_sessions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub thread_id: String,
    pub title: String,
    pub problem_summary: Option<String>,
    pub status: String,
    pub engine_used: String,
    pub provider_or_model: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Typed representation of a row in `conversation_log`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationTurnRecord {
    pub id: i64,
    pub thread_id: String,
    pub role: String,
    pub content: String,
    pub buttons_json: Option<String>,
    pub buttons: Option<Value>,
    pub turn_index: i64,
    pub created_at: String,
}

/// Result of checking for orphaned `'active'` sessions on startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashLockStatus {
    pub locked: bool,
    pub action_required: Option<String>, // None | "resume" | "reconcile_required"
    pub orphaned_session: Option<SessionRecord>,
}

/// Return the Kestrel local application data directory (`KESTREL_STORAGE_DIR`, legacy `FIXAI_STORAGE_DIR`, `%LOCALAPPDATA%\FixAI`, or `$XDG_DATA_HOME/FixAI`).
pub fn get_app_data_dir() -> PathBuf {
    for var in ["KESTREL_STORAGE_DIR", "FIXAI_STORAGE_DIR"] {
        if let Ok(override_dir) = env::var(var) {
            let trimmed = override_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    if let Ok(local_app_data) = env::var("LOCALAPPDATA") {
        let trimmed = local_app_data.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("FixAI");
        }
    }
    if let Ok(xdg_data) = env::var("XDG_DATA_HOME") {
        let trimmed = xdg_data.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("FixAI");
        }
    }
    if let Some(base) = dirs::data_local_dir() {
        return base.join("FixAI");
    }
    PathBuf::from(".").join("FixAI")
}

/// Return the Kestrel ProgramData directory (`KESTREL_STORAGE_DIR`, legacy `FIXAI_STORAGE_DIR`, or `%ProgramData%\FixAI`).
pub fn get_program_data_dir() -> PathBuf {
    for var in ["KESTREL_STORAGE_DIR", "FIXAI_STORAGE_DIR"] {
        if let Ok(override_dir) = env::var(var) {
            let trimmed = override_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    if let Ok(pd) = env::var("ProgramData") {
        let trimmed = pd.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("FixAI");
        }
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\ProgramData").join("FixAI")
    }
    #[cfg(not(windows))]
    {
        get_app_data_dir()
    }
}

/// Return the default path to `fixai.db`.
pub fn get_default_db_path() -> PathBuf {
    get_app_data_dir().join("fixai.db")
}

fn valid_thread_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]+$").expect("valid thread_id regex"))
}

pub fn is_safe_thread_id(thread_id: &str) -> bool {
    !thread_id.is_empty()
        && thread_id.len() <= 128
        && thread_id != "."
        && thread_id != ".."
        && !thread_id.contains("..")
        && valid_thread_id_regex().is_match(thread_id)
}

fn remove_child_dir_strict(parent: &Path, child_name: &str) {
    let target = parent.join(child_name);
    let Ok(meta) = fs::symlink_metadata(&target) else {
        return;
    };
    if meta.file_type().is_symlink() {
        let _ = fs::remove_file(&target);
        return;
    }
    let (Ok(canon_parent), Ok(canon_target)) = (fs::canonicalize(parent), fs::canonicalize(&target))
    else {
        return;
    };
    if canon_target != canon_parent && canon_target.starts_with(&canon_parent) {
        let _ = fs::remove_dir_all(&canon_target);
    }
}

/// Remove per-session `%LOCALAPPDATA%\FixAI\sessions\<id>` and `%ProgramData%\FixAI\staging\<id>`.
pub fn cleanup_session_artifacts(
    thread_id: &str,
    session_base_dir: Option<&Path>,
    program_data_dir: Option<&Path>,
) {
    if !is_safe_thread_id(thread_id) {
        return;
    }

    let data_root = session_base_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(get_app_data_dir);
    remove_child_dir_strict(&data_root.join("sessions"), thread_id);

    let pd_root = program_data_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(get_program_data_dir);
    remove_child_dir_strict(&pd_root.join("staging"), thread_id);
}

fn row_to_session(row: &Row<'_>) -> rusqlite::Result<SessionRecord> {
    Ok(SessionRecord {
        thread_id: row.get("thread_id")?,
        title: row.get("title")?,
        problem_summary: row.get("problem_summary")?,
        status: row.get("status")?,
        engine_used: row.get("engine_used")?,
        provider_or_model: row.get("provider_or_model")?,
        created_at: row.get("created_at")?,
        updated_at: row.get("updated_at")?,
    })
}

fn validate_status(status: &str) -> Result<()> {
    if !VALID_SESSION_STATUSES.contains(&status) {
        bail!("Invalid session status: {status}");
    }
    Ok(())
}

/// Thread-safe SQLite database manager for FixAI.
#[derive(Clone)]
pub struct DatabaseManager {
    pub db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl DatabaseManager {
    pub fn new(db_path: Option<PathBuf>) -> Result<Self> {
        let resolved = db_path.unwrap_or_else(get_default_db_path);
        if let Some(parent) = resolved.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create DB directory {}", parent.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(e) = fs::set_permissions(parent, fs::Permissions::from_mode(0o700)) {
                    tracing::warn!("Failed to chmod 0700 DB dir {}: {e}", parent.display());
                }
            }
        }
        let conn = Connection::open(&resolved)
            .with_context(|| format!("Failed to open SQLite database {}", resolved.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = fs::set_permissions(&resolved, fs::Permissions::from_mode(0o600)) {
                tracing::warn!("Failed to chmod 0600 DB file {}: {e}", resolved.display());
            }
        }
        conn.execute_batch(
            "PRAGMA busy_timeout=5000;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             PRAGMA journal_mode=WAL;",
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for suffix in ["-wal", "-shm"] {
                let sidecar = PathBuf::from(format!("{}{suffix}", resolved.display()));
                if sidecar.exists() {
                    if let Err(e) = fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600))
                    {
                        tracing::warn!("Failed to chmod 0600 {}: {e}", sidecar.display());
                    }
                }
            }
        }

        let mgr = Self {
            db_path: resolved,
            conn: Arc::new(Mutex::new(conn)),
        };
        mgr.initialize()?;
        Ok(mgr)
    }

    /// Create all FixAI tables and partial unique indexes idempotently.
    pub fn initialize(&self) -> Result<()> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute_batch("BEGIN;")?;
        let res = (|| -> Result<()> {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS app_config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS chat_sessions (
                    thread_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    problem_summary TEXT,
                    status TEXT NOT NULL,
                    engine_used TEXT NOT NULL,
                    provider_or_model TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS conversation_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    thread_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    buttons_json TEXT,
                    turn_index INTEGER NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS conversation_delta (
                    thread_id TEXT PRIMARY KEY,
                    delta_json TEXT NOT NULL,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS graph_checkpoints (
                    thread_id TEXT PRIMARY KEY,
                    state_json TEXT NOT NULL,
                    next_node TEXT,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS stats_alarm_rules (
                    id TEXT PRIMARY KEY,
                    metric TEXT NOT NULL,
                    rule_json TEXT NOT NULL,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS stats_alarm_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id TEXT NOT NULL,
                    metric TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    value REAL NOT NULL,
                    threshold REAL NOT NULL,
                    unit TEXT NOT NULL,
                    message TEXT NOT NULL,
                    timestamp_unix_ms INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_stats_alarm_events_ts
                    ON stats_alarm_events(timestamp_unix_ms DESC);
                CREATE TABLE IF NOT EXISTS command_approval_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    approval_id TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    node TEXT NOT NULL,
                    command TEXT NOT NULL,
                    command_kind TEXT NOT NULL,
                    second_pass_verdict TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    approved INTEGER NOT NULL,
                    auto_allowed INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    timestamp_unix_ms INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_cmd_approval_ts
                    ON command_approval_log(timestamp_unix_ms DESC);
                CREATE TABLE IF NOT EXISTS open_exposures (
                    exposure_id TEXT PRIMARY KEY,
                    thread_id TEXT NOT NULL,
                    node TEXT NOT NULL,
                    command TEXT NOT NULL,
                    exposure_scope TEXT NOT NULL,
                    why_no_safer_alternative TEXT NOT NULL,
                    reclose_commands_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    closed_at_ms INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_open_exposures_status
                    ON open_exposures(status, created_at_ms DESC);
                CREATE TABLE IF NOT EXISTS conversation_compactions (
                    thread_id TEXT PRIMARY KEY,
                    compacted_through_turn INTEGER NOT NULL,
                    compaction_json TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS eval_results (
                    eval_id TEXT PRIMARY KEY,
                    thread_id TEXT NOT NULL,
                    trace_id TEXT,
                    evaluator TEXT NOT NULL,
                    score REAL NOT NULL,
                    passed INTEGER NOT NULL,
                    comment TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_eval_results_thread
                    ON eval_results(thread_id, created_at_ms DESC);
                CREATE INDEX IF NOT EXISTS idx_eval_results_ts
                    ON eval_results(created_at_ms DESC);
                CREATE TABLE IF NOT EXISTS agent_memory (
                    memory_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    os_name TEXT NOT NULL,
                    topic TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    source_thread_id TEXT,
                    hit_count INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_agent_memory_os_kind
                    ON agent_memory(os_name, kind, updated_at_ms DESC);
                CREATE INDEX IF NOT EXISTS idx_agent_memory_updated
                    ON agent_memory(updated_at_ms DESC);
                CREATE INDEX IF NOT EXISTS idx_conv_log_thread_turn
                    ON conversation_log(thread_id, turn_index);
                CREATE INDEX IF NOT EXISTS idx_cmd_approval_thread
                    ON command_approval_log(thread_id, timestamp_unix_ms DESC);
                CREATE INDEX IF NOT EXISTS idx_open_exposures_thread
                    ON open_exposures(thread_id, status);",
            )?;

            // Migrate legacy `session_id` column to `thread_id` if present
            let mut stmt = conn.prepare("PRAGMA table_info(chat_sessions);")?;
            let cols: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            drop(stmt);
            if cols.iter().any(|c| c == "session_id") && !cols.iter().any(|c| c == "thread_id") {
                conn.execute_batch(
                    "ALTER TABLE chat_sessions RENAME COLUMN session_id TO thread_id;",
                )?;
            }

            conn.execute_batch(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_single_active
                 ON chat_sessions(status) WHERE status = 'active';",
            )?;
            Ok(())
        })();

        match res {
            Ok(()) => {
                conn.execute_batch("COMMIT;")?;
                Ok(())
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    // ------------------------------------------------------------------
    // Crash-lock reconciliation & session lifecycle
    // ------------------------------------------------------------------

    pub fn get_active_session(&self) -> Result<Option<SessionRecord>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let rec = conn
            .query_row(
                "SELECT thread_id, title, problem_summary, status, engine_used, provider_or_model, created_at, updated_at
                 FROM chat_sessions WHERE status = 'active' LIMIT 1;",
                [],
                row_to_session,
            )
            .optional()?;
        Ok(rec)
    }

    pub fn check_crash_lock(&self, resume_thread_id: Option<&str>) -> Result<CrashLockStatus> {
        let active = self.get_active_session()?;
        let Some(session) = active else {
            return Ok(CrashLockStatus {
                locked: false,
                action_required: None,
                orphaned_session: None,
            });
        };

        if let Some(resume_id) = resume_thread_id {
            if session.thread_id == resume_id {
                return Ok(CrashLockStatus {
                    locked: false,
                    action_required: Some("resume".to_string()),
                    orphaned_session: Some(session),
                });
            }
        }

        Ok(CrashLockStatus {
            locked: true,
            action_required: Some("reconcile_required".to_string()),
            orphaned_session: Some(session),
        })
    }

    pub fn create_session(
        &self,
        thread_id: &str,
        title: &str,
        engine_used: &str,
        provider_or_model: &str,
        problem_summary: Option<&str>,
        status: &str,
    ) -> Result<SessionRecord> {
        validate_status(status)?;
        if status == "active" {
            if let Some(existing) = self.get_active_session()? {
                return Err(ActiveSessionConflictError {
                    active_session: existing,
                }
                .into());
            }
        }

        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<SessionRecord> {
            conn.execute(
                "INSERT INTO chat_sessions (
                    thread_id, title, problem_summary, status, engine_used, provider_or_model
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6);",
                params![
                    thread_id,
                    title,
                    problem_summary,
                    status,
                    engine_used,
                    provider_or_model
                ],
            )?;
            let row = conn.query_row(
                "SELECT thread_id, title, problem_summary, status, engine_used, provider_or_model, created_at, updated_at
                 FROM chat_sessions WHERE thread_id = ?1;",
                params![thread_id],
                row_to_session,
            )?;
            Ok(row)
        })();

        match res {
            Ok(rec) => {
                conn.execute_batch("COMMIT;")?;
                Ok(rec)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                drop(conn);
                if status == "active" {
                    if let Ok(Some(active)) = self.get_active_session() {
                        return Err(ActiveSessionConflictError {
                            active_session: active,
                        }
                        .into());
                    }
                }
                Err(e)
            }
        }
    }

    pub fn reconcile_orphaned_session(
        &self,
        thread_id: &str,
        resolution: &str,
    ) -> Result<Option<SessionRecord>> {
        if self.get_session(thread_id)?.is_none() {
            return Ok(None);
        }
        let target_status = match resolution {
            "resume" => "active",
            "rollback_completed" => "completed",
            "archive" => "archived",
            other => bail!("Unsupported reconciliation resolution: {other}"),
        };
        self.update_session_status(thread_id, target_status, None, None)
    }

    pub fn update_session_status(
        &self,
        thread_id: &str,
        status: &str,
        problem_summary: Option<&str>,
        title: Option<&str>,
    ) -> Result<Option<SessionRecord>> {
        validate_status(status)?;
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<Option<SessionRecord>> {
            conn.execute(
                "UPDATE chat_sessions
                 SET status = ?1,
                     problem_summary = COALESCE(?2, problem_summary),
                     title = COALESCE(?3, title),
                     updated_at = CURRENT_TIMESTAMP
                 WHERE thread_id = ?4;",
                params![status, problem_summary, title, thread_id],
            )?;
            let row = conn
                .query_row(
                    "SELECT thread_id, title, problem_summary, status, engine_used, provider_or_model, created_at, updated_at
                     FROM chat_sessions WHERE thread_id = ?1;",
                    params![thread_id],
                    row_to_session,
                )
                .optional()?;
            Ok(row)
        })();

        match res {
            Ok(rec) => {
                conn.execute_batch("COMMIT;")?;
                Ok(rec)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                drop(conn);
                if status == "active" {
                    if let Ok(Some(active)) = self.get_active_session() {
                        return Err(ActiveSessionConflictError {
                            active_session: active,
                        }
                        .into());
                    }
                }
                Err(e)
            }
        }
    }

    pub fn get_session(&self, thread_id: &str) -> Result<Option<SessionRecord>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let rec = conn
            .query_row(
                "SELECT thread_id, title, problem_summary, status, engine_used, provider_or_model, created_at, updated_at
                 FROM chat_sessions WHERE thread_id = ?1;",
                params![thread_id],
                row_to_session,
            )
            .optional()?;
        Ok(rec)
    }

    pub fn list_sessions(&self) -> Result<Vec<SessionRecord>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT thread_id, title, problem_summary, status, engine_used, provider_or_model, created_at, updated_at
             FROM chat_sessions ORDER BY updated_at DESC, created_at DESC;",
        )?;
        let rows = stmt
            .query_map([], row_to_session)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn delete_session(
        &self,
        thread_id: &str,
        session_base_dir: Option<&Path>,
        program_data_dir: Option<&Path>,
    ) -> Result<bool> {
        let deleted = {
            let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM conversation_log WHERE thread_id = ?1;",
                params![thread_id],
            )?;
            tx.execute(
                "DELETE FROM conversation_delta WHERE thread_id = ?1;",
                params![thread_id],
            )?;
            tx.execute(
                "DELETE FROM conversation_compactions WHERE thread_id = ?1;",
                params![thread_id],
            )?;
            tx.execute(
                "DELETE FROM graph_checkpoints WHERE thread_id = ?1;",
                params![thread_id],
            )?;
            tx.execute(
                "DELETE FROM command_approval_log WHERE thread_id = ?1;",
                params![thread_id],
            )?;
            tx.execute(
                "DELETE FROM open_exposures WHERE thread_id = ?1;",
                params![thread_id],
            )?;
            tx.execute(
                "DELETE FROM eval_results WHERE thread_id = ?1;",
                params![thread_id],
            )?;
            let n = tx.execute(
                "DELETE FROM chat_sessions WHERE thread_id = ?1;",
                params![thread_id],
            )?;
            tx.commit()?;
            n > 0
        };

        cleanup_session_artifacts(thread_id, session_base_dir, program_data_dir);
        Ok(deleted)
    }

    // ------------------------------------------------------------------
    // app_config
    // ------------------------------------------------------------------

    pub fn get_config(&self, key: &str, default: Option<&str>) -> Result<Option<String>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let val = conn
            .query_row(
                "SELECT value FROM app_config WHERE key = ?1;",
                params![key],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        Ok(val.or_else(|| default.map(|s| s.to_string())))
    }

    pub fn set_config(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO app_config (key, value, updated_at)
             VALUES (?1, ?2, CURRENT_TIMESTAMP)
             ON CONFLICT(key) DO UPDATE SET
                 value = excluded.value,
                 updated_at = CURRENT_TIMESTAMP;",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_all_config(&self) -> Result<HashMap<String, String>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt = conn.prepare("SELECT key, value FROM app_config;")?;
        let mut map = HashMap::new();
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (k, v) = row?;
            map.insert(k, v);
        }
        Ok(map)
    }

    // ------------------------------------------------------------------
    // conversation_log & conversation_delta
    // ------------------------------------------------------------------

    pub fn append_conversation_turn(
        &self,
        thread_id: &str,
        role: &str,
        content: &str,
        turn_index: i64,
        buttons: Option<&Value>,
    ) -> Result<i64> {
        let buttons_json = buttons.map(|b| serde_json::to_string(b)).transpose()?;
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO conversation_log (thread_id, role, content, buttons_json, turn_index)
             VALUES (?1, ?2, ?3, ?4, ?5);",
            params![thread_id, role, content, buttons_json, turn_index],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_conversation_log(&self, thread_id: &str) -> Result<Vec<ConversationTurnRecord>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, thread_id, role, content, buttons_json, turn_index, created_at
             FROM conversation_log
             WHERE thread_id = ?1
             ORDER BY turn_index ASC, id ASC;",
        )?;
        let rows = stmt
            .query_map(params![thread_id], |r| {
                let buttons_json: Option<String> = r.get(4)?;
                let buttons = buttons_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok());
                Ok(ConversationTurnRecord {
                    id: r.get(0)?,
                    thread_id: r.get(1)?,
                    role: r.get(2)?,
                    content: r.get(3)?,
                    buttons_json,
                    buttons,
                    turn_index: r.get(5)?,
                    created_at: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn save_conversation_delta(&self, thread_id: &str, delta_json: &str) -> Result<()> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO conversation_delta (thread_id, delta_json, updated_at)
             VALUES (?1, ?2, CURRENT_TIMESTAMP)
             ON CONFLICT(thread_id) DO UPDATE SET
                 delta_json = excluded.delta_json,
                 updated_at = CURRENT_TIMESTAMP;",
            params![thread_id, delta_json],
        )?;
        Ok(())
    }

    pub fn get_conversation_delta(&self, thread_id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let val = conn
            .query_row(
                "SELECT delta_json FROM conversation_delta WHERE thread_id = ?1;",
                params![thread_id],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        Ok(val)
    }

    pub fn clear_conversation_delta(&self, thread_id: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let n = conn.execute(
            "DELETE FROM conversation_delta WHERE thread_id = ?1;",
            params![thread_id],
        )?;
        Ok(n > 0)
    }

    // ------------------------------------------------------------------
    // Native Graph Checkpoints (replaces LangGraph AsyncSqliteSaver)
    // ------------------------------------------------------------------

    pub fn save_checkpoint(
        &self,
        thread_id: &str,
        state: &TroubleshooterState,
        next_node: Option<&str>,
    ) -> Result<()> {
        let state_json = serde_json::to_string(state)?;
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO graph_checkpoints (thread_id, state_json, next_node, updated_at)
             VALUES (?1, ?2, ?3, CURRENT_TIMESTAMP)
             ON CONFLICT(thread_id) DO UPDATE SET
                 state_json = excluded.state_json,
                 next_node = excluded.next_node,
                 updated_at = CURRENT_TIMESTAMP;",
            params![thread_id, state_json, next_node],
        )?;
        Ok(())
    }

    pub fn load_checkpoint(
        &self,
        thread_id: &str,
    ) -> Result<Option<(TroubleshooterState, Option<String>)>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let row: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT state_json, next_node FROM graph_checkpoints WHERE thread_id = ?1;",
                params![thread_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((state_json, next_node)) => {
                let state: TroubleshooterState = serde_json::from_str(&state_json)?;
                Ok(Some((state, next_node)))
            }
            None => Ok(None),
        }
    }

    // ------------------------------------------------------------------
    // Stats Alarm Rules & Events
    // ------------------------------------------------------------------

    pub fn seed_default_alarm_rules_if_empty(&self) -> Result<()> {
        let count: i64 = {
            let conn = self.conn.lock().expect("db mutex poisoned");
            conn.query_row("SELECT COUNT(*) FROM stats_alarm_rules;", [], |r| r.get(0))?
        };
        if count > 0 {
            return Ok(());
        }
        for rule in crate::stats::alarms::default_alarm_rules() {
            self.upsert_alarm_rule(&rule)?;
        }
        Ok(())
    }

    pub fn upsert_alarm_rule(&self, rule: &crate::stats::alarms::AlarmRule) -> Result<()> {
        let rule_json = serde_json::to_string(rule)?;
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO stats_alarm_rules (id, metric, rule_json, updated_at)
             VALUES (?1, ?2, ?3, CURRENT_TIMESTAMP)
             ON CONFLICT(id) DO UPDATE SET
                 metric = excluded.metric,
                 rule_json = excluded.rule_json,
                 updated_at = CURRENT_TIMESTAMP;",
            params![rule.id, rule.metric.as_str(), rule_json],
        )?;
        Ok(())
    }

    pub fn list_alarm_rules(&self) -> Result<Vec<crate::stats::alarms::AlarmRule>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut stmt =
            conn.prepare("SELECT rule_json FROM stats_alarm_rules ORDER BY id ASC;")?;
        let mut rules = Vec::new();
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            let raw = row?;
            if let Ok(rule) = serde_json::from_str::<crate::stats::alarms::AlarmRule>(&raw) {
                rules.push(rule);
            }
        }
        Ok(rules)
    }

    pub fn delete_alarm_rule(&self, rule_id: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let n = conn.execute(
            "DELETE FROM stats_alarm_rules WHERE id = ?1;",
            params![rule_id],
        )?;
        Ok(n > 0)
    }

    pub fn reset_default_alarm_rules(&self) -> Result<()> {
        {
            let conn = self.conn.lock().expect("db mutex poisoned");
            conn.execute("DELETE FROM stats_alarm_rules;", [])?;
        }
        for rule in crate::stats::alarms::default_alarm_rules() {
            self.upsert_alarm_rule(&rule)?;
        }
        Ok(())
    }

    pub fn record_alarm_event(&self, ev: &crate::stats::alarms::AlarmEvent) -> Result<()> {
        let severity = serde_json::to_string(&ev.severity)?
            .trim_matches('"')
            .to_string();
        let conn = self.conn.lock().expect("db mutex poisoned");
        let safe_msg = crate::runner::redact_secrets(&ev.message, &[]);
        conn.execute(
            "INSERT INTO stats_alarm_events (
                rule_id, metric, kind, severity, value, threshold, unit, message, timestamp_unix_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);",
            params![
                ev.rule_id,
                ev.metric.as_str(),
                ev.kind,
                severity,
                ev.value,
                ev.threshold,
                ev.unit,
                safe_msg,
                ev.timestamp_unix_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_alarm_events(&self, limit: usize) -> Result<Vec<crate::stats::alarms::AlarmEvent>> {
        let cap = limit.clamp(1, 500) as i64;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT rule_id, metric, kind, severity, value, threshold, unit, message, timestamp_unix_ms
             FROM stats_alarm_events
             ORDER BY timestamp_unix_ms DESC, id DESC
             LIMIT ?1;",
        )?;
        let rows = stmt
            .query_map(params![cap], |r| {
                let metric_str: String = r.get(1)?;
                let sev_str: String = r.get(3)?;
                let metric = crate::stats::metrics::MetricKind::parse(&metric_str)
                    .unwrap_or(crate::stats::metrics::MetricKind::CpuUsagePct);
                let severity = match sev_str.as_str() {
                    "critical" => crate::stats::alarms::AlarmSeverity::Critical,
                    "info" => crate::stats::alarms::AlarmSeverity::Info,
                    _ => crate::stats::alarms::AlarmSeverity::Warning,
                };
                Ok(crate::stats::alarms::AlarmEvent {
                    rule_id: r.get(0)?,
                    metric,
                    kind: r.get(2)?,
                    severity,
                    value: r.get(4)?,
                    threshold: r.get(5)?,
                    unit: r.get(6)?,
                    message: r.get(7)?,
                    timestamp_unix_ms: r.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // ------------------------------------------------------------------
    // Command Approval Audit Log
    // ------------------------------------------------------------------

    pub fn record_command_approval(
        &self,
        entry: &crate::command_gate::CommandApprovalLogEntry,
    ) -> Result<()> {
        let safe_cmd = crate::runner::redact_secrets(&entry.command, &[]);
        let safe_expl = crate::runner::redact_secrets(&entry.explanation, &[]);
        let safe_reason = crate::runner::redact_secrets(&entry.reason, &[]);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO command_approval_log (
                approval_id, thread_id, node, command, command_kind, second_pass_verdict,
                risk_level, explanation, approved, auto_allowed, reason, timestamp_unix_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12);",
            params![
                entry.approval_id,
                entry.thread_id,
                entry.node,
                safe_cmd,
                entry.command_kind,
                entry.second_pass_verdict,
                entry.risk_level,
                safe_expl,
                if entry.approved { 1i64 } else { 0i64 },
                if entry.auto_allowed { 1i64 } else { 0i64 },
                safe_reason,
                entry.timestamp_unix_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_command_approvals(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::command_gate::CommandApprovalLogEntry>> {
        let cap = limit.clamp(1, 500) as i64;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT approval_id, thread_id, node, command, command_kind, second_pass_verdict,
                    risk_level, explanation, approved, auto_allowed, reason, timestamp_unix_ms
             FROM command_approval_log
             ORDER BY timestamp_unix_ms DESC, id DESC
             LIMIT ?1;",
        )?;
        let rows = stmt
            .query_map(params![cap], |r| {
                Ok(crate::command_gate::CommandApprovalLogEntry {
                    approval_id: r.get(0)?,
                    thread_id: r.get(1)?,
                    node: r.get(2)?,
                    command: r.get(3)?,
                    command_kind: r.get(4)?,
                    second_pass_verdict: r.get(5)?,
                    risk_level: r.get(6)?,
                    explanation: r.get(7)?,
                    approved: r.get::<_, i64>(8)? != 0,
                    auto_allowed: r.get::<_, i64>(9)? != 0,
                    reason: r.get(10)?,
                    timestamp_unix_ms: r.get(11)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // ------------------------------------------------------------------
    // Open External Exposures Ledger (ports / firewalls / remote access)
    // ------------------------------------------------------------------

    pub fn record_open_exposure(
        &self,
        entry: &crate::command_gate::OpenExposureRecord,
    ) -> Result<()> {
        let safe_reclose: Vec<String> = entry
            .reclose_commands
            .iter()
            .map(|c| crate::runner::redact_secrets(c, &[]))
            .collect();
        let reclose_json = serde_json::to_string(&safe_reclose)?;
        let safe_cmd = crate::runner::redact_secrets(&entry.command, &[]);
        let safe_why = crate::runner::redact_secrets(&entry.why_no_safer_alternative, &[]);
        let safe_notes = crate::runner::redact_secrets(&entry.notes, &[]);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO open_exposures (
                exposure_id, thread_id, node, command, exposure_scope, why_no_safer_alternative,
                reclose_commands_json, status, notes, created_at_ms, closed_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(exposure_id) DO UPDATE SET
                 status = excluded.status,
                 notes = excluded.notes,
                 closed_at_ms = excluded.closed_at_ms;",
            params![
                entry.exposure_id,
                entry.thread_id,
                entry.node,
                safe_cmd,
                entry.exposure_scope,
                safe_why,
                reclose_json,
                entry.status,
                safe_notes,
                entry.created_at_ms,
                entry.closed_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn mark_exposure_status(
        &self,
        exposure_id: &str,
        status: &str,
        notes: &str,
        closed_at_ms: Option<i64>,
    ) -> Result<bool> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let n = conn.execute(
            "UPDATE open_exposures
             SET status = ?1, notes = ?2, closed_at_ms = ?3
             WHERE exposure_id = ?4;",
            params![status, notes, closed_at_ms, exposure_id],
        )?;
        Ok(n > 0)
    }

    pub fn list_open_exposures_for_thread(
        &self,
        thread_id: &str,
        only_open: bool,
    ) -> Result<Vec<crate::command_gate::OpenExposureRecord>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let sql = if only_open {
            "SELECT exposure_id, thread_id, node, command, exposure_scope, why_no_safer_alternative,
                    reclose_commands_json, status, notes, created_at_ms, closed_at_ms
             FROM open_exposures WHERE thread_id = ?1 AND status = 'open'
             ORDER BY created_at_ms DESC LIMIT 100;"
        } else {
            "SELECT exposure_id, thread_id, node, command, exposure_scope, why_no_safer_alternative,
                    reclose_commands_json, status, notes, created_at_ms, closed_at_ms
             FROM open_exposures WHERE thread_id = ?1
             ORDER BY created_at_ms DESC LIMIT 100;"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt
            .query_map(params![thread_id], |r| {
                let raw_json: String = r.get(6)?;
                let reclose_commands: Vec<String> =
                    serde_json::from_str(&raw_json).unwrap_or_default();
                Ok(crate::command_gate::OpenExposureRecord {
                    exposure_id: r.get(0)?,
                    thread_id: r.get(1)?,
                    node: r.get(2)?,
                    command: r.get(3)?,
                    exposure_scope: r.get(4)?,
                    why_no_safer_alternative: r.get(5)?,
                    reclose_commands,
                    status: r.get(7)?,
                    notes: r.get(8)?,
                    created_at_ms: r.get(9)?,
                    closed_at_ms: r.get(10)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn list_open_exposures(
        &self,
        only_open: bool,
    ) -> Result<Vec<crate::command_gate::OpenExposureRecord>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let sql = if only_open {
            "SELECT exposure_id, thread_id, node, command, exposure_scope, why_no_safer_alternative,
                    reclose_commands_json, status, notes, created_at_ms, closed_at_ms
             FROM open_exposures WHERE status = 'open'
             ORDER BY created_at_ms DESC;"
        } else {
            "SELECT exposure_id, thread_id, node, command, exposure_scope, why_no_safer_alternative,
                    reclose_commands_json, status, notes, created_at_ms, closed_at_ms
             FROM open_exposures
             ORDER BY created_at_ms DESC LIMIT 100;"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt
            .query_map([], |r| {
                let raw_json: String = r.get(6)?;
                let reclose_commands: Vec<String> =
                    serde_json::from_str(&raw_json).unwrap_or_default();
                Ok(crate::command_gate::OpenExposureRecord {
                    exposure_id: r.get(0)?,
                    thread_id: r.get(1)?,
                    node: r.get(2)?,
                    command: r.get(3)?,
                    exposure_scope: r.get(4)?,
                    why_no_safer_alternative: r.get(5)?,
                    reclose_commands,
                    status: r.get(7)?,
                    notes: r.get(8)?,
                    created_at_ms: r.get(9)?,
                    closed_at_ms: r.get(10)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // ------------------------------------------------------------------
    // conversation_compactions, eval_results & agent_memory
    // ------------------------------------------------------------------

    pub fn save_conversation_compaction(
        &self,
        thread_id: &str,
        compacted_through_turn: i64,
        compaction_json: &str,
    ) -> Result<()> {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO conversation_compactions (thread_id, compacted_through_turn, compaction_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(thread_id) DO UPDATE SET
                 compacted_through_turn = excluded.compacted_through_turn,
                 compaction_json = excluded.compaction_json,
                 updated_at_ms = excluded.updated_at_ms;",
            params![thread_id, compacted_through_turn, compaction_json, now_ms],
        )?;
        Ok(())
    }

    pub fn get_conversation_compaction(
        &self,
        thread_id: &str,
    ) -> Result<Option<(i64, String, i64)>> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let row = conn
            .query_row(
                "SELECT compacted_through_turn, compaction_json, updated_at_ms
                 FROM conversation_compactions WHERE thread_id = ?1;",
                params![thread_id],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)),
            )
            .optional()?;
        Ok(row)
    }

    pub fn record_eval_result(&self, record: &EvalResultRow) -> Result<()> {
        if !record.score.is_finite() || !(0.0..=1.0).contains(&record.score) {
            bail!("Eval score must be a finite number in 0.0..=1.0.");
        }
        let safe_comment = crate::runner::redact_secrets(&record.comment, &[]);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO eval_results (
                eval_id, thread_id, trace_id, evaluator, score, passed, comment, details_json, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(eval_id) DO UPDATE SET
                 trace_id = COALESCE(excluded.trace_id, eval_results.trace_id),
                 score = excluded.score,
                 passed = excluded.passed,
                 comment = excluded.comment,
                 details_json = excluded.details_json,
                 created_at_ms = excluded.created_at_ms;",
            params![
                record.eval_id,
                record.thread_id,
                record.trace_id.as_deref(),
                record.evaluator,
                record.score,
                if record.passed { 1i64 } else { 0i64 },
                safe_comment,
                record.details_json,
                record.created_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn list_eval_results(
        &self,
        thread_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<EvalResultRow>> {
        let cap = limit.max(1).min(500) as i64;
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut out = Vec::new();
        if let Some(tid) = thread_id {
            let mut stmt = conn.prepare(
                "SELECT eval_id, thread_id, trace_id, evaluator, score, passed, comment, details_json, created_at_ms
                 FROM eval_results
                 WHERE thread_id = ?1
                 ORDER BY created_at_ms DESC, evaluator ASC
                 LIMIT ?2;",
            )?;
            let rows = stmt.query_map(params![tid, cap], map_eval_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT eval_id, thread_id, trace_id, evaluator, score, passed, comment, details_json, created_at_ms
                 FROM eval_results
                 ORDER BY created_at_ms DESC, evaluator ASC
                 LIMIT ?1;",
            )?;
            let rows = stmt.query_map(params![cap], map_eval_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn upsert_agent_memory(&self, record: &AgentMemoryRow) -> Result<()> {
        let tags_json = serde_json::to_string(&record.tags)?;
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "INSERT INTO agent_memory (
                memory_id, kind, os_name, topic, content, tags_json, source_thread_id, hit_count, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(memory_id) DO UPDATE SET
                 topic = excluded.topic,
                 content = excluded.content,
                 tags_json = excluded.tags_json,
                 source_thread_id = excluded.source_thread_id,
                 updated_at_ms = excluded.updated_at_ms;",
            params![
                record.memory_id,
                record.kind,
                record.os_name,
                record.topic,
                record.content,
                tags_json,
                record.source_thread_id.as_deref(),
                record.hit_count,
                record.created_at_ms,
                record.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn list_agent_memory(
        &self,
        os_name: Option<&str>,
        kind: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AgentMemoryRow>> {
        let cap = limit.max(1).min(500) as i64;
        let conn = self.conn.lock().expect("db mutex poisoned");
        let mut out = Vec::new();
        match (os_name, kind) {
            (Some(os), Some(k)) => {
                let mut stmt = conn.prepare(
                    "SELECT memory_id, kind, os_name, topic, content, tags_json, source_thread_id, hit_count, created_at_ms, updated_at_ms
                     FROM agent_memory
                     WHERE LOWER(os_name) = LOWER(?1) AND kind = ?2
                     ORDER BY updated_at_ms DESC LIMIT ?3;",
                )?;
                let rows = stmt.query_map(params![os, k, cap], map_memory_row)?;
                for r in rows {
                    out.push(r?);
                }
            }
            (Some(os), None) => {
                let mut stmt = conn.prepare(
                    "SELECT memory_id, kind, os_name, topic, content, tags_json, source_thread_id, hit_count, created_at_ms, updated_at_ms
                     FROM agent_memory
                     WHERE LOWER(os_name) = LOWER(?1)
                     ORDER BY updated_at_ms DESC LIMIT ?2;",
                )?;
                let rows = stmt.query_map(params![os, cap], map_memory_row)?;
                for r in rows {
                    out.push(r?);
                }
            }
            (None, Some(k)) => {
                let mut stmt = conn.prepare(
                    "SELECT memory_id, kind, os_name, topic, content, tags_json, source_thread_id, hit_count, created_at_ms, updated_at_ms
                     FROM agent_memory
                     WHERE kind = ?1
                     ORDER BY updated_at_ms DESC LIMIT ?2;",
                )?;
                let rows = stmt.query_map(params![k, cap], map_memory_row)?;
                for r in rows {
                    out.push(r?);
                }
            }
            (None, None) => {
                let mut stmt = conn.prepare(
                    "SELECT memory_id, kind, os_name, topic, content, tags_json, source_thread_id, hit_count, created_at_ms, updated_at_ms
                     FROM agent_memory
                     ORDER BY updated_at_ms DESC LIMIT ?1;",
                )?;
                let rows = stmt.query_map(params![cap], map_memory_row)?;
                for r in rows {
                    out.push(r?);
                }
            }
        }
        Ok(out)
    }

    pub fn bump_agent_memory_hit(&self, memory_id: &str) -> Result<()> {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let conn = self.conn.lock().expect("db mutex poisoned");
        conn.execute(
            "UPDATE agent_memory SET hit_count = hit_count + 1, updated_at_ms = ?2 WHERE memory_id = ?1;",
            params![memory_id, now_ms],
        )?;
        Ok(())
    }

    pub fn delete_agent_memory(&self, memory_id: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("db mutex poisoned");
        let n = conn.execute(
            "DELETE FROM agent_memory WHERE memory_id = ?1;",
            params![memory_id],
        )?;
        Ok(n > 0)
    }

    // ------------------------------------------------------------------
    // WAL maintenance
    // ------------------------------------------------------------------

    pub fn wal_checkpoint(&self, mode: &str) -> Result<(i64, i64, i64)> {
        let normalized = match mode.to_uppercase().as_str() {
            "PASSIVE" => "PASSIVE",
            "FULL" => "FULL",
            "RESTART" => "RESTART",
            "TRUNCATE" => "TRUNCATE",
            other => bail!("Invalid WAL checkpoint mode: {other}"),
        };
        let conn = self.conn.lock().expect("db mutex poisoned");
        let sql = format!("PRAGMA wal_checkpoint({normalized});");
        let tuple = conn.query_row(&sql, [], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        })?;
        Ok(tuple)
    }
}

/// Persisted evaluator score row stored in `eval_results`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalResultRow {
    pub eval_id: String,
    pub thread_id: String,
    pub trace_id: Option<String>,
    pub evaluator: String,
    pub score: f64,
    pub passed: bool,
    pub comment: String,
    pub details_json: String,
    pub created_at_ms: i64,
}

/// Persisted cross-session episodic/semantic memory row stored in `agent_memory`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMemoryRow {
    pub memory_id: String,
    pub kind: String, // "known_fix" | "failed_attempt" | "env_fact" | "user_preference"
    pub os_name: String,
    pub topic: String,
    pub content: String,
    pub tags: Vec<String>,
    pub source_thread_id: Option<String>,
    pub hit_count: i64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

fn map_eval_row(r: &Row<'_>) -> rusqlite::Result<EvalResultRow> {
    let passed_int: i64 = r.get(5)?;
    Ok(EvalResultRow {
        eval_id: r.get(0)?,
        thread_id: r.get(1)?,
        trace_id: r.get(2)?,
        evaluator: r.get(3)?,
        score: r.get(4)?,
        passed: passed_int != 0,
        comment: r.get(6)?,
        details_json: r.get(7)?,
        created_at_ms: r.get(8)?,
    })
}

fn map_memory_row(r: &Row<'_>) -> rusqlite::Result<AgentMemoryRow> {
    let tags_raw: String = r.get(5)?;
    let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
    Ok(AgentMemoryRow {
        memory_id: r.get(0)?,
        kind: r.get(1)?,
        os_name: r.get(2)?,
        topic: r.get(3)?,
        content: r.get(4)?,
        tags,
        source_thread_id: r.get(6)?,
        hit_count: r.get(7)?,
        created_at_ms: r.get(8)?,
        updated_at_ms: r.get(9)?,
    })
}
