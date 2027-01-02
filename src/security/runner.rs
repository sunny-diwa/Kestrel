//! Phase execution runner, 10-minute watchdog, Windows Job Objects, and reboot handshake.

use std::collections::HashMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(any(windows, target_os = "linux"))]
use std::process::Command;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use futures_util::future::BoxFuture;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::process::Command as AsyncCommand;

use crate::db::{get_app_data_dir, DatabaseManager};
use crate::guardrails::assert_script_safe;

pub const DEFAULT_PHASE_TIMEOUT_SECONDS: f64 = 600.0; // 10-minute resetting watchdog
pub const REBOOT_TASK_NAME: &str = "FixAI_RebootResume";
pub const TRANSIENT_LOCK_BACKOFF_SECONDS: &[f64] = &[1.0, 2.0, 4.0, 8.0, 16.0];

pub const PS_TRANSIENT_LOCK_HELPER: &str = r#"function Invoke-WithLockRetry {
    param(
        [Parameter(Mandatory=$true)][scriptblock]$Action
    )
    $delays = @(1, 2, 4, 8, 16)
    for ($attempt = 0; $attempt -le $delays.Count; $attempt++) {
        try {
            return (& $Action)
        } catch {
            $msg = $_.Exception.Message
            $isLock = ($msg -match 'being used by another process|sharing violation|cannot access the file|StopPending|StartPending|locked|in use')
            if ($isLock -and $attempt -lt $delays.Count) {
                Start-Sleep -Seconds $delays[$attempt]
                continue
            }
            throw
        }
    }
}"#;

const SENSITIVE_ENV_EXACT: &[&str] = &[
    "LANGCHAIN_API_KEY",
    "LANGCHAIN_TRACING_V2",
    "LANGCHAIN_PROJECT",
    "LANGSMITH_API_KEY",
    "TAVILY_API_KEY",
    "OPENAI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_GENERATIVE_AI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GROQ_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENROUTER_API_KEY",
    "MISTRAL_API_KEY",
];

const SENSITIVE_ENV_PREFIXES: &[&str] = &["LANGCHAIN_", "LANGSMITH_", "AWS_"];
const SENSITIVE_ENV_SUBSTRINGS: &[&str] = &[
    "API_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "DATABASE_URL",
    "REDIS_URL",
    "PGPASSFILE",
    "KUBECONFIG",
    "SSH_AUTH_SOCK",
    "DOCKER_AUTH_CONFIG",
    "GOOGLE_APPLICATION_CREDENTIALS",
];

fn transient_lock_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(being used by another process|sharing violation|error_sharing_violation|cannot access the file|lock timeout|stoppending|startpending|registry key.*marked for deletion|could not get lock|waiting for cache lock|dpkg.*lock|resource temporarily unavailable|text file busy|device or resource busy)",
        )
        .expect("valid transient lock regex")
    })
}

fn secret_redaction_rules() -> &'static Vec<(Regex, &'static str)> {
    static RULES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            (Regex::new(r"sk-[A-Za-z0-9_-]{12,}").unwrap(), "[REDACTED]"),
            (Regex::new(r"AIza[0-9A-Za-z_-]{20,}").unwrap(), "[REDACTED]"),
            (Regex::new(r"tvly-[A-Za-z0-9_-]{12,}").unwrap(), "[REDACTED]"),
            (Regex::new(r"gsk_[A-Za-z0-9_-]{12,}").unwrap(), "[REDACTED]"),
            (Regex::new(r"nvapi-[A-Za-z0-9_-]{12,}").unwrap(), "[REDACTED]"),
            (Regex::new(r"lsv2_[A-Za-z0-9_-]{12,}").unwrap(), "[REDACTED]"),
            (Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(), "[REDACTED]"),
            (Regex::new(r"gh[pousr]_[A-Za-z0-9_]{20,}").unwrap(), "[REDACTED]"),
            (Regex::new(r"github_pat_[A-Za-z0-9_]{20,}").unwrap(), "[REDACTED]"),
            (Regex::new(r"xox[baprs]-[A-Za-z0-9-]{10,}").unwrap(), "[REDACTED]"),
            (Regex::new(r"hf_[A-Za-z0-9]{20,}").unwrap(), "[REDACTED]"),
            (
                Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----").unwrap(),
                "[REDACTED_PRIVATE_KEY]",
            ),
            (
                Regex::new(r#"(?i)(x-goog-api-key['":\s=]+)[A-Za-z0-9._/+=-]{8,}"#).unwrap(),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r"(?i)((?:Bearer|Basic)\s+)[A-Za-z0-9._/+=-]{8,}").unwrap(),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r"(?i)([?&](?:api_?key|access_?token|token|key)=)[^&\s'\x22]+").unwrap(),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r#"(?i)\b((?:password|passwd|client_secret|api_key|secret|token)\s*[:=]\s*['"]?)[^\s'"&;,]{6,}"#).unwrap(),
                "${1}[REDACTED]",
            ),
        ]
    })
}

/// Structured outcome of executing a single PowerShell diagnostic/repair phase.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhaseResult {
    pub exit_code: i32,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    pub classification: String, // "success" | "retryable" | "fatal" | "reboot_requested"
    pub fatal: bool,
    pub retryable: bool,
    pub reboot_requested: bool,
    pub timed_out: bool,
    #[serde(default)]
    pub reason: String,
    pub phase_index: usize,
    pub duration_seconds: f64,
    #[serde(default)]
    pub denied_by_user: bool,
}

/// Escape ASCII and Unicode PowerShell curly single-quote delimiters for safe single-quoted interpolation.
pub fn escape_ps_single_quoted(raw: &str) -> String {
    raw.replace('\'', "''")
        .replace('\u{2018}', "''")
        .replace('\u{2019}', "''")
        .replace('\u{201A}', "''")
        .replace('\u{201B}', "''")
}

/// Return a copy of the environment with LangChain/LangSmith and API secrets stripped.
pub fn build_sanitized_env() -> HashMap<String, String> {
    build_sanitized_env_from(env::vars())
}

pub fn build_sanitized_env_from<I>(vars: I) -> HashMap<String, String>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut sanitized = HashMap::new();
    for (key, value) in vars {
        let upper = key.to_uppercase();
        if SENSITIVE_ENV_EXACT.contains(&upper.as_str()) {
            continue;
        }
        if SENSITIVE_ENV_PREFIXES
            .iter()
            .any(|p| upper.starts_with(p))
        {
            continue;
        }
        if SENSITIVE_ENV_SUBSTRINGS.iter().any(|s| upper.contains(s)) {
            continue;
        }
        sanitized.insert(key, value);
    }
    sanitized
}

/// Redact API keys and bearer tokens in memory before writing logs to disk.
pub fn redact_secrets(text: &str, extra_secrets: &[String]) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut redacted = text.to_string();
    for secret in extra_secrets {
        if secret.len() >= 4 {
            redacted = redacted.replace(secret, "[REDACTED]");
        }
    }
    for (re, replacement) in secret_redaction_rules() {
        redacted = re.replace_all(&redacted, *replacement).into_owned();
    }
    redacted
}

/// Classify a PowerShell exit code according to the FixAI execution contract.
pub fn classify_exit_code(
    exit_code: i32,
    timed_out: bool,
    current_phase: usize,
    total_phases: usize,
) -> &'static str {
    if timed_out || exit_code == 99 || exit_code < 0 || exit_code > 100 {
        return "fatal";
    }
    if exit_code == 0 {
        return "success";
    }
    if exit_code == 100 {
        return if current_phase < total_phases {
            "reboot_requested"
        } else {
            "success"
        };
    }
    if (1..=98).contains(&exit_code) {
        return "retryable";
    }
    "fatal"
}

pub fn is_transient_lock_error(stderr: &str) -> bool {
    !stderr.is_empty() && transient_lock_regex().is_match(stderr)
}

// ---------------------------------------------------------------------------
// Windows Job Object Process Isolation (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub struct WindowsJobObject {
    handle: Option<windows::Win32::Foundation::HANDLE>,
    pub assigned: bool,
}

#[cfg(windows)]
impl WindowsJobObject {
    pub fn new() -> Self {
        use windows::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        let handle = unsafe { CreateJobObjectW(None, None) }.ok();
        if let Some(h) = handle {
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = unsafe {
                SetInformationJobObject(
                    h,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const std::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            }
            .is_ok();
            if ok {
                return Self {
                    handle: Some(h),
                    assigned: false,
                };
            }
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(h);
            }
        }
        Self {
            handle: None,
            assigned: false,
        }
    }

    pub fn assign_pid(&mut self, pid: u32) -> bool {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::JobObjects::AssignProcessToJobObject;
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
        };
        let Some(job) = self.handle else {
            return false;
        };
        if pid == 0 {
            return false;
        }
        let Ok(proc_handle) =
            (unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid) })
        else {
            return false;
        };
        let ok = unsafe { AssignProcessToJobObject(job, proc_handle) }.is_ok();
        unsafe {
            let _ = CloseHandle(proc_handle);
        }
        if ok {
            self.assigned = true;
        }
        ok
    }

    pub fn terminate(&mut self, exit_code: u32) -> bool {
        use windows::Win32::System::JobObjects::TerminateJobObject;
        let Some(job) = self.handle else {
            return false;
        };
        unsafe { TerminateJobObject(job, exit_code) }.is_ok()
    }

    pub fn close(&mut self) {
        if let Some(h) = self.handle.take() {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(h);
            }
        }
    }
}

#[cfg(windows)]
unsafe impl Send for WindowsJobObject {}
#[cfg(windows)]
unsafe impl Sync for WindowsJobObject {}

#[cfg(all(unix, not(windows)))]
pub struct WindowsJobObject {
    pgid: Option<libc::pid_t>,
    pub assigned: bool,
}

#[cfg(all(unix, not(windows)))]
impl WindowsJobObject {
    pub fn new() -> Self {
        Self {
            pgid: None,
            assigned: false,
        }
    }

    pub fn assign_pid(&mut self, pid: u32) -> bool {
        if pid == 0 || pid > i32::MAX as u32 {
            return false;
        }
        let target = pid as libc::pid_t;
        // Safety guard: only track a PID that leads its own isolated process group
        // distinct from our own PGID and PID, so `killpg` can never kill FixAI or its parent shell.
        let our_pid = unsafe { libc::getpid() };
        let our_pgid = unsafe { libc::getpgrp() };
        let target_pgid = unsafe { libc::getpgid(target) };
        if target == our_pid || target_pgid != target || target_pgid == our_pgid {
            return false;
        }
        self.pgid = Some(target);
        self.assigned = true;
        true
    }

    pub fn clear_reaped(&mut self) {
        self.pgid = None;
        self.assigned = false;
    }

    pub fn terminate(&mut self, _exit_code: u32) -> bool {
        let Some(pgid) = self.pgid.take() else {
            return false;
        };
        let rc = unsafe { libc::killpg(pgid, libc::SIGKILL) };
        rc == 0
    }

    pub fn close(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            // Reap any remaining grandchildren in the isolated process group (ignore ESRCH).
            unsafe {
                let _ = libc::killpg(pgid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(not(any(windows, unix)))]
pub struct WindowsJobObject {
    pub assigned: bool,
}

#[cfg(not(any(windows, unix)))]
impl WindowsJobObject {
    pub fn new() -> Self {
        Self { assigned: false }
    }

    pub fn assign_pid(&mut self, _pid: u32) -> bool {
        false
    }

    pub fn terminate(&mut self, _exit_code: u32) -> bool {
        false
    }

    pub fn close(&mut self) {}
}

impl Default for WindowsJobObject {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WindowsJobObject {
    fn drop(&mut self) {
        self.close();
    }
}

// ---------------------------------------------------------------------------
// On-Disk State Journaling (phase.txt + redacted log.txt)
// ---------------------------------------------------------------------------

pub fn get_session_dir(thread_id: &str, base_dir: Option<&Path>) -> PathBuf {
    let root = base_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(get_app_data_dir);
    let safe_id = if crate::db::is_safe_thread_id(thread_id) {
        thread_id.to_string()
    } else {
        let mut cleaned = thread_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect::<String>();
        if cleaned.is_empty() {
            cleaned = "invalid-session".to_string();
        }
        if cleaned.len() > 64 {
            cleaned.truncate(64);
        }
        let upper = cleaned.to_ascii_uppercase();
        let stem = upper.split('.').next().unwrap_or(&upper);
        if matches!(
            stem,
            "CON" | "PRN" | "AUX" | "NUL"
                | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
                | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
        ) {
            cleaned = format!("sess-{cleaned}");
        }
        cleaned
    };
    root.join("sessions").join(safe_id)
}

/// Manages per-session `phase.txt` state journaling and secret-redacted `log.txt`.
#[derive(Debug, Clone)]
pub struct PhaseJournal {
    pub session_dir: PathBuf,
    pub phase_file: PathBuf,
    pub log_file: PathBuf,
}

impl PhaseJournal {
    pub fn new(session_dir: PathBuf) -> Self {
        let phase_file = session_dir.join("phase.txt");
        let log_file = session_dir.join("log.txt");
        Self {
            session_dir,
            phase_file,
            log_file,
        }
    }

    pub fn write_phase(&self, phase: usize, status: &str) -> Result<()> {
        fs::create_dir_all(&self.session_dir)?;
        restrict_administrators_acl(&self.session_dir, true);
        let payload = serde_json::to_string(&json!({
            "phase": phase,
            "status": status
        }))?;
        let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let tmp = self.phase_file.with_extension(format!("tmp-{suffix}"));
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(payload.as_bytes())?;
            f.flush()?;
        }
        restrict_administrators_acl(&tmp, false);
        fs::rename(&tmp, &self.phase_file)?;
        restrict_administrators_acl(&self.phase_file, false);
        Ok(())
    }

    pub fn read_phase(&self) -> Value {
        if let Ok(raw) = fs::read_to_string(&self.phase_file) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if val.is_object() && val.get("phase").is_some() && val.get("status").is_some() {
                    return val;
                }
            }
        }
        json!({"phase": 1, "status": "PENDING"})
    }

    pub fn append_log(&self, header: &str, stdout: &str, stderr: &str) -> Result<()> {
        fs::create_dir_all(&self.session_dir)?;
        restrict_administrators_acl(&self.session_dir, true);
        if let Ok(meta) = fs::symlink_metadata(&self.log_file) {
            if meta.file_type().is_symlink() {
                anyhow::bail!("Refusing to append to symlinked log file.");
            }
        }
        let clean_out = redact_secrets(stdout, &[]);
        let clean_err = redact_secrets(stderr, &[]);
        let mut entry = format!("=== {header} ===\n");
        if !clean_out.is_empty() {
            entry.push_str(&format!("[STDOUT]\n{clean_out}\n"));
        }
        if !clean_err.is_empty() {
            entry.push_str(&format!("[STDERR]\n{clean_err}\n"));
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&self.log_file)?;
        file.write_all(entry.as_bytes())?;
        Ok(())
    }
}

pub fn build_powershell_command(script_text: &str) -> Vec<String> {
    vec![
        "powershell.exe".to_string(),
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-ExecutionPolicy".to_string(),
        "Bypass".to_string(),
        "-Command".to_string(),
        script_text.to_string(),
    ]
}

/// Build an isolated non-interactive `bash` invocation for Linux/Unix execution.
pub fn build_bash_command(script_text: &str) -> Vec<String> {
    vec![
        "bash".to_string(),
        "--noprofile".to_string(),
        "--norc".to_string(),
        "-euo".to_string(),
        "pipefail".to_string(),
        "-c".to_string(),
        script_text.to_string(),
    ]
}

/// Build the native platform shell invocation (`powershell.exe` on Windows, `bash` on Linux/Unix).
pub fn build_shell_command(script_text: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        build_powershell_command(script_text)
    }
    #[cfg(not(windows))]
    {
        build_bash_command(script_text)
    }
}

/// Restrict a file or directory DACL strictly to Administrators/SYSTEM on Windows,
/// or owner-only (`0700` dir / `0600` file) on Unix/Linux.
pub fn restrict_administrators_acl(path: &Path, is_dir: bool) {
    #[cfg(windows)]
    {
        let perm = if is_dir { "(OI)(CI)F" } else { "(F)" };
        let sys_root = env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let icacls = PathBuf::from(sys_root).join("System32").join("icacls.exe");
        let exe = if icacls.is_file() {
            icacls.as_os_str()
        } else {
            std::ffi::OsStr::new("icacls.exe")
        };
        if let Ok(status) = Command::new(exe)
            .args([
                &path.to_string_lossy().to_string(),
                "/inheritance:r",
                "/grant:r",
                &format!("*S-1-5-32-544:{perm}"),
                &format!("*S-1-5-18:{perm}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            if !status.success() {
                tracing::warn!("icacls returned non-zero status for {}", path.display());
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                tracing::warn!("Refusing to chmod symlink {}", path.display());
                return;
            }
        }
        let mode = if is_dir { 0o700 } else { 0o600 };
        if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
            tracing::warn!("Failed to set mode {mode:o} on {}: {e}", path.display());
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (path, is_dir);
    }
}

fn safe_duration_from_secs(secs: f64, fallback_secs: f64, min_secs: f64) -> Duration {
    const MAX_SECS: f64 = 86_400.0;
    let v = if secs.is_finite() {
        secs
    } else {
        fallback_secs
    };
    Duration::from_secs_f64(v.clamp(min_secs, MAX_SECS))
}

/// Optional callback receiving redacted stdout/stderr chunks during command execution.
pub type OutputChunkCallback = Arc<dyn Fn(String) + Send + Sync>;

tokio::task_local! {
    static CURRENT_OUTPUT_CHUNK_CB: OutputChunkCallback;
}

/// Run an async block with live redacted stdout/stderr chunk streaming enabled.
pub async fn with_output_chunk_callback<F, T>(cb: OutputChunkCallback, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    CURRENT_OUTPUT_CHUNK_CB.scope(cb, fut).await
}

fn emit_global_output_chunk(raw: &str) {
    let clean = redact_secrets(raw, &[]);
    if clean.is_empty() {
        return;
    }
    let _ = CURRENT_OUTPUT_CHUNK_CB.try_with(|cb| cb(clean));
}

async fn read_bounded_pipe<R: tokio::io::AsyncRead + Unpin>(
    mut reader: Option<R>,
    max_bytes: usize,
) -> String {
    use tokio::io::AsyncReadExt;
    let Some(mut r) = reader.take() else {
        return String::new();
    };
    let mut out = Vec::new();
    let mut buf = vec![0u8; 8192];
    let mut truncated = false;
    loop {
        match r.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if let Ok(preview) = std::str::from_utf8(&buf[..n.min(240)]) {
                    emit_global_output_chunk(preview);
                }
                let remaining = max_bytes.saturating_sub(out.len());
                if remaining > 0 {
                    out.extend_from_slice(&buf[..n.min(remaining)]);
                }
                if n > remaining {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    let mut text = String::from_utf8_lossy(&out).into_owned();
    if truncated {
        text.push_str("\n...[output truncated at 4 MiB safety cap]");
    }
    text
}

/// Injectable async subprocess executor for deterministic testing.
pub type SubprocessExecutor = Arc<
    dyn Fn(Vec<String>, HashMap<String, String>, usize, f64) -> BoxFuture<'static, (i32, String, String)>
        + Send
        + Sync,
>;

/// Execute a phase inside a Windows Job Object with a resetting watchdog timer.
#[allow(clippy::too_many_arguments)]
pub async fn run_phase_with_watchdog(
    cmd: Vec<String>,
    phase_index: usize,
    total_phases: usize,
    timeout_secs: f64,
    script_text: Option<&str>,
    session_dir: Option<&Path>,
    update_phase_journal: bool,
    subprocess_executor: Option<&SubprocessExecutor>,
) -> Result<PhaseResult> {
    if let Some(script) = script_text {
        assert_script_safe(Some(script))?;
    }

    let sanitized_env = build_sanitized_env();
    let journal = session_dir.map(|d| PhaseJournal::new(d.to_path_buf()));
    if let Some(j) = &journal {
        if update_phase_journal {
            let _ = j.write_phase(phase_index, "RUNNING");
        }
    }

    let started = Instant::now();
    let timeout_dur = safe_duration_from_secs(timeout_secs, DEFAULT_PHASE_TIMEOUT_SECONDS, 0.01);

    let (exit_code, stdout, stderr, timed_out) = if let Some(exec) = subprocess_executor {
        match tokio::time::timeout(
            timeout_dur,
            exec(cmd, sanitized_env, phase_index, timeout_secs),
        )
        .await
        {
            Ok((code, out, err)) => (code, out, err, false),
            Err(_) => (
                99,
                String::new(),
                format!("Phase {phase_index} timed out after {timeout_secs}s"),
                true,
            ),
        }
    } else if cmd.is_empty() {
        (
            99,
            String::new(),
            "Refusing to execute empty command vector.".to_string(),
            false,
        )
    } else {
        let mut command = AsyncCommand::new(&cmd[0]);
        command
            .args(&cmd[1..])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .env_clear()
            .envs(&sanitized_env);
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.as_std_mut().process_group(0);
        }

        let mut child = command.spawn()?;
        let mut job = WindowsJobObject::new();
        if let Some(pid) = child.id() {
            job.assign_pid(pid);
        }
        const MAX_PIPE_BYTES: usize = 4 * 1024 * 1024;
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let run_fut = Box::pin(async {
            let (out, err, status) = tokio::join!(
                read_bounded_pipe(stdout_pipe, MAX_PIPE_BYTES),
                read_bounded_pipe(stderr_pipe, MAX_PIPE_BYTES),
                child.wait()
            );
            (status, out, err)
        });

        match tokio::time::timeout(timeout_dur, run_fut).await {
            Ok((Ok(status), out, err)) => {
                #[cfg(all(unix, not(windows)))]
                job.clear_reaped();
                (status.code().unwrap_or(99), out, err, false)
            }
            Ok((Err(e), out, err)) => {
                #[cfg(all(unix, not(windows)))]
                job.clear_reaped();
                (99, out, if err.is_empty() { e.to_string() } else { err }, false)
            }
            Err(_) => {
                job.terminate(99);
                (
                    99,
                    String::new(),
                    format!("Phase {phase_index} timed out after {timeout_secs} seconds."),
                    true,
                )
            }
        }
    };

    let duration_seconds = (started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    let clean_stdout = redact_secrets(&stdout, &[]);
    let clean_stderr = redact_secrets(&stderr, &[]);
    let classification = classify_exit_code(exit_code, timed_out, phase_index, total_phases);

    if let Some(j) = &journal {
        let _ = j.append_log(
            &format!("Phase {phase_index} (exit={exit_code}, {classification})"),
            &clean_stdout,
            &clean_stderr,
        );
        if update_phase_journal {
            match classification {
                "reboot_requested" => {
                    let _ = j.write_phase(phase_index + 1, "REBOOT_REQUESTED");
                }
                "success" => {
                    let status = if phase_index >= total_phases {
                        "COMPLETED"
                    } else {
                        "PENDING"
                    };
                    let _ = j.write_phase(phase_index, status);
                }
                "fatal" => {
                    let _ = j.write_phase(phase_index, "FAILED");
                }
                _ => {}
            }
        }
    }

    let reason = if timed_out {
        format!("Phase timed out after {timeout_secs}s")
    } else if classification == "fatal" {
        let s = clean_stderr.trim();
        if s.is_empty() {
            format!("Phase {phase_index} failed with exit code {exit_code}")
        } else {
            s.to_string()
        }
    } else if classification == "retryable" {
        let s = clean_stderr.trim();
        if s.is_empty() {
            format!("Phase {phase_index} requested retry (exit {exit_code})")
        } else {
            s.to_string()
        }
    } else if classification == "reboot_requested" {
        format!("Phase {phase_index} requested controlled reboot (exit 100)")
    } else {
        String::new()
    };

    Ok(PhaseResult {
        exit_code,
        stdout: clean_stdout,
        stderr: clean_stderr,
        classification: classification.to_string(),
        fatal: classification == "fatal",
        retryable: classification == "retryable",
        reboot_requested: classification == "reboot_requested",
        timed_out,
        reason,
        phase_index,
        duration_seconds,
        denied_by_user: false,
    })
}

/// Run a phase with 5-attempt exponential backoff (1s, 2s, 4s, 8s, 16s) on transient locks.
#[allow(clippy::too_many_arguments)]
pub async fn run_phase_with_lock_retry(
    cmd: Vec<String>,
    phase_index: usize,
    total_phases: usize,
    timeout_secs: f64,
    script_text: Option<&str>,
    session_dir: Option<&Path>,
    update_phase_journal: bool,
    subprocess_executor: Option<&SubprocessExecutor>,
    backoff_delays: &[f64],
) -> Result<PhaseResult> {
    let mut result = run_phase_with_watchdog(
        cmd.clone(),
        phase_index,
        total_phases,
        timeout_secs,
        script_text,
        session_dir,
        update_phase_journal,
        subprocess_executor,
    )
    .await?;

    for &delay in backoff_delays {
        if result.exit_code == 0 || result.fatal || result.reboot_requested || result.timed_out {
            break;
        }
        if !is_transient_lock_error(&result.stderr) {
            break;
        }
        tokio::time::sleep(safe_duration_from_secs(delay, 1.0, 0.0)).await;
        result = run_phase_with_watchdog(
            cmd.clone(),
            phase_index,
            total_phases,
            timeout_secs,
            script_text,
            session_dir,
            update_phase_journal,
            subprocess_executor,
        )
        .await?;
    }
    Ok(result)
}

pub fn build_tier2_health_check_script() -> &'static str {
    #[cfg(windows)]
    {
        "$ErrorActionPreference = 'Stop'; \
         $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }); \
         if ($adapters.Count -eq 0) { Write-Error 'No active network adapters up'; exit 99 }; \
         try { Resolve-DnsName -Name 'localhost' -ErrorAction Stop | Out-Null } \
         catch { Write-Error 'DNS resolution check failed'; exit 99 }; \
         foreach ($svcName in @('Dnscache', 'Dhcp', 'BFE')) { \
           $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue; \
           if ($svc -and $svc.StartType -ne 'Disabled' -and $svc.Status -ne 'Running') { \
             Write-Error \"Core service $svcName is not running ($($svc.Status))\"; exit 99 \
           } \
         }; \
         exit 0"
    }
    #[cfg(target_os = "macos")]
    {
        "set -eu; \
         ifconfig 2>/dev/null | grep -q 'status: active' || { echo 'No active network interface detected' >&2; exit 99; }; \
         dscacheutil -q host -a name localhost >/dev/null 2>&1 || { echo 'Localhost DNS check failed' >&2; exit 99; }; \
         exit 0"
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        "set -eu; \
         if command -v ip >/dev/null 2>&1; then \
           ip -o link show up | grep -vq 'lo:' || { echo 'No active network interfaces up' >&2; exit 99; }; \
         fi; \
         if command -v getent >/dev/null 2>&1; then \
           getent hosts localhost >/dev/null 2>&1 || { echo 'DNS/hosts check failed for localhost' >&2; exit 99; }; \
         fi; \
         if command -v systemctl >/dev/null 2>&1; then \
           for svc in NetworkManager systemd-networkd systemd-resolved; do \
             if systemctl is-enabled \"$svc\" >/dev/null 2>&1 && ! systemctl is-active \"$svc\" >/dev/null 2>&1; then \
               echo \"Core service $svc is not active\" >&2; exit 99; \
             fi; \
           done; \
         fi; \
         exit 0"
    }
}

/// Execute Tier 2 health gate; on failure/timeout, dispatch rollback script in-process.
pub async fn run_tier2_health_gate_and_rollback(
    phase_index: usize,
    total_phases: usize,
    rollback_code: Option<&str>,
    timeout_secs: f64,
    session_dir: Option<&Path>,
    subprocess_executor: Option<&SubprocessExecutor>,
) -> Result<(bool, PhaseResult, Option<Value>)> {
    let health_script = build_tier2_health_check_script();
    let health_res = run_phase_with_watchdog(
        build_shell_command(health_script),
        phase_index,
        total_phases,
        timeout_secs,
        Some(health_script),
        session_dir,
        false,
        subprocess_executor,
    )
    .await?;

    if health_res.exit_code == 0 && !health_res.fatal {
        return Ok((true, health_res, None));
    }

    let mut rb_output = None;
    if let Some(code) = rollback_code {
        if !code.trim().is_empty() {
            let rb_res = run_phase_with_watchdog(
                build_shell_command(code),
                1,
                1,
                timeout_secs.max(DEFAULT_PHASE_TIMEOUT_SECONDS),
                Some(code),
                session_dir,
                false,
                subprocess_executor,
            )
            .await?;
            let succeeded = rb_res.exit_code == 0 && !rb_res.fatal;
            let mut val = serde_json::to_value(&rb_res)?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("succeeded".to_string(), Value::Bool(succeeded));
                obj.insert("in_process_watchdog".to_string(), Value::Bool(true));
            }
            rb_output = Some(val);
        }
    }

    Ok((false, health_res, rb_output))
}

// ---------------------------------------------------------------------------
// Interactive Reboot Handshake Protocol
// ---------------------------------------------------------------------------

pub fn resolve_app_executable() -> String {
    if let Ok(env_exe) = env::var("FIXAI_APP_EXE") {
        let trimmed = env_exe.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_file() {
            return trimmed.to_string();
        }
    }
    if let Ok(cur) = env::current_exe() {
        let mut dir = cur.parent();
        for _ in 0..3 {
            if let Some(d) = dir {
                let candidate = d.join("FixAI.exe");
                if candidate.is_file() {
                    return candidate.to_string_lossy().to_string();
                }
                dir = d.parent();
            } else {
                break;
            }
        }
        return cur.to_string_lossy().to_string();
    }
    "fixai".to_string()
}

pub fn build_reboot_resume_task_script(
    thread_id: &str,
    app_executable: &str,
    interactive_user: Option<&str>,
) -> String {
    let safe_tid = if crate::db::is_safe_thread_id(thread_id) {
        thread_id.to_string()
    } else {
        thread_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
            .collect()
    };
    let escaped_exe = escape_ps_single_quoted(app_executable);
    let escaped_tid = escape_ps_single_quoted(&safe_tid);
    let user_expr = if let Some(u) = interactive_user {
        format!("$user = '{}'", escape_ps_single_quoted(u))
    } else {
        "$user = \"$env:USERDOMAIN\\$env:USERNAME\"".to_string()
    };
    format!(
        "$arg = '--resume-session {escaped_tid}'; \
         $action = New-ScheduledTaskAction -Execute '{escaped_exe}' -Argument $arg; \
         {user_expr}; \
         $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user; \
         $principal = New-ScheduledTaskPrincipal -UserId $user -RunLevel Highest; \
         Register-ScheduledTask -TaskName '{REBOOT_TASK_NAME}' \
         -Action $action -Trigger $trigger -Principal $principal -Force"
    )
}

#[cfg(windows)]
fn enable_shutdown_privilege() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_SUCCESS, HANDLE, LUID};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
        TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut h_token = HANDLE::default();
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut h_token,
        )
    };
    if opened.is_err() {
        return false;
    }

    let wide_name: Vec<u16> = "SeShutdownPrivilege"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut luid = LUID::default();
    let ok = if unsafe { LookupPrivilegeValueW(None, PCWSTR(wide_name.as_ptr()), &mut luid) }.is_ok()
    {
        let mut tp = TOKEN_PRIVILEGES::default();
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        // AdjustTokenPrivileges returns Ok(()) even on ERROR_NOT_ALL_ASSIGNED, so verify GetLastError().
        unsafe {
            AdjustTokenPrivileges(h_token, false, Some(&tp), 0, None, None).is_ok()
                && GetLastError() == ERROR_SUCCESS
        }
    } else {
        false
    };
    unsafe {
        let _ = CloseHandle(h_token);
    }
    ok
}

/// Build an XDG autostart `.desktop` entry for resuming a Kestrel session after Linux reboot.
pub fn build_linux_autostart_desktop(thread_id: &str, app_executable: &str) -> String {
    let safe_exe = app_executable
        .replace(['\n', '\r'], " ")
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    let safe_tid: String = thread_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect();
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Kestrel Reboot Resume\n\
         Exec=\"{safe_exe}\" --resume-session {safe_tid}\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n"
    )
}

#[cfg(target_os = "linux")]
fn linux_autostart_file() -> Option<PathBuf> {
    if let Ok(cfg) = env::var("XDG_CONFIG_HOME") {
        let trimmed = cfg.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_absolute() {
            return Some(PathBuf::from(trimmed).join("autostart").join("fixai-reboot-resume.desktop"));
        }
    }
    dirs::config_dir().map(|d| d.join("autostart").join("fixai-reboot-resume.desktop"))
}

pub fn initiate_reboot_handshake(
    thread_id: &str,
    next_phase: usize,
    db_manager: &DatabaseManager,
    session_base_dir: Option<&Path>,
    app_executable: Option<&str>,
    dry_run: bool,
) -> Result<Value> {
    let session_dir = get_session_dir(thread_id, session_base_dir);
    let journal = PhaseJournal::new(session_dir);
    journal.write_phase(next_phase, "REBOOT_REQUESTED")?;
    let wal_result = db_manager.wal_checkpoint("FULL")?;

    let exe = app_executable
        .map(|s| s.to_string())
        .unwrap_or_else(resolve_app_executable);
    let register_script = if cfg!(target_os = "linux") {
        build_linux_autostart_desktop(thread_id, &exe)
    } else if cfg!(windows) {
        build_reboot_resume_task_script(thread_id, &exe, None)
    } else {
        format!("# macOS reboot resume requires manual relaunch: {exe} --resume-session {thread_id}")
    };

    #[cfg(windows)]
    if !dry_run {
        let ps_cmd = build_powershell_command(&register_script);
        let _ = Command::new(&ps_cmd[0])
            .args(&ps_cmd[1..])
            .env_clear()
            .envs(build_sanitized_env())
            .output()?;
        let mut rebooted = false;
        if enable_shutdown_privilege() {
            use windows::Win32::System::Shutdown::{
                ExitWindowsEx, EWX_FORCEIFHUNG, EWX_REBOOT, SHUTDOWN_REASON,
            };
            rebooted =
                unsafe { ExitWindowsEx(EWX_REBOOT | EWX_FORCEIFHUNG, SHUTDOWN_REASON(0)) }.is_ok();
        }
        if !rebooted {
            let _ = Command::new("shutdown.exe").args(["/r", "/t", "0"]).output();
        }
    }
    #[cfg(target_os = "linux")]
    if !dry_run {
        if let Some(autostart_path) = linux_autostart_file() {
            if let Some(parent) = autostart_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&autostart_path, &register_script)?;
            restrict_administrators_acl(&autostart_path, false);
        }
        let ok = Command::new("systemctl")
            .arg("reboot")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            let _ = Command::new("reboot")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    let _ = dry_run;

    Ok(json!({
        "thread_id": thread_id,
        "next_phase": next_phase,
        "status": "REBOOT_REQUESTED",
        "wal_checkpoint": [wal_result.0, wal_result.1, wal_result.2],
        "task_name": REBOOT_TASK_NAME,
        "app_executable": exe,
        "register_script": register_script,
        "dry_run": dry_run
    }))
}

pub fn unregister_reboot_task(dry_run: bool) -> bool {
    if dry_run {
        return false;
    }
    #[cfg(windows)]
    {
        let ps = format!(
            "Unregister-ScheduledTask -TaskName '{REBOOT_TASK_NAME}' -Confirm:$false -ErrorAction SilentlyContinue"
        );
        let cmd = build_powershell_command(&ps);
        Command::new(&cmd[0])
            .args(&cmd[1..])
            .env_clear()
            .envs(build_sanitized_env())
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(path) = linux_autostart_file() {
            if path.exists() {
                return fs::remove_file(path).is_ok();
            }
        }
        false
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

/// Lock-free stop/run signal shared between WebSocket IPC and the graph runner task.
#[derive(Debug, Clone, Default)]
pub struct StopSignal {
    stop_requested: Arc<AtomicBool>,
    is_running: Arc<AtomicBool>,
}

impl StopSignal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn request_stop(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
    }

    pub fn clear_stop(&self) {
        self.stop_requested.store(false, Ordering::SeqCst);
    }

    pub fn is_stop_requested(&self) -> bool {
        self.stop_requested.load(Ordering::SeqCst)
    }

    pub fn set_running(&self, running: bool) {
        self.is_running.store(running, Ordering::SeqCst);
    }

    pub fn is_running(&self) -> bool {
        self.is_running.load(Ordering::SeqCst)
    }
}
