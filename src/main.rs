//! Primary CLI entry point for the Kestrel Rust diagnostic & telemetry engine.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use clap::Parser;
use uuid::Uuid;

use kestrel::db::{get_app_data_dir, get_default_db_path, DatabaseManager};
use kestrel::graph::{prepare_post_reboot_resume, GraphRunner, DEFAULT_RECURSION_LIMIT};
use kestrel::nodes::RuntimeDependencies;
#[cfg(windows)]
use kestrel::runner::WindowsJobObject;
use kestrel::runner::{get_session_dir, unregister_reboot_task, PhaseJournal};
use kestrel::llm_factory::{
    arun_smoke_test, load_dotenv_if_present, resolve_groq_base_url, resolve_groq_model,
};
use kestrel::server::KestrelServer;
use kestrel::state::TroubleshooterState;
use kestrel::stats::{
    JsonlFileAlarmSink, StatsConfig, StatsService, TracingAlarmSink, WebhookAlarmSink,
};

#[derive(Parser, Debug)]
#[command(name = "kestrel", about = "Kestrel Rust Diagnostic & Telemetry Engine")]
struct Cli {
    /// Enable verbose developer logging.
    #[arg(long)]
    dev: bool,

    /// Start the authenticated WebSocket IPC server.
    #[arg(long)]
    server: bool,

    /// WebSocket IPC port (0 binds an ephemeral port on 127.0.0.1).
    #[arg(long, default_value_t = 0)]
    port: u16,

    /// Resume an interrupted/post-reboot session by thread_id.
    #[arg(long = "resume-session")]
    resume_session: Option<String>,

    /// Run a deterministic CLI diagnostic loop for the given issue description.
    #[arg(long = "mock-issue")]
    mock_issue: Option<String>,

    /// Inject a mock exit code for a phase, formatted as <phase>:<code_int>.
    #[arg(long = "inject-exit")]
    inject_exits: Vec<String>,

    /// Optional SQLite database path override.
    #[arg(long = "db-path")]
    db_path: Option<PathBuf>,

    /// Optional Electron parent PID to watch for clean child termination.
    #[arg(long = "parent-pid")]
    parent_pid: Option<u32>,

    /// Optional storage root override (equivalent to FIXAI_STORAGE_DIR).
    #[arg(long = "storage-dir")]
    storage_dir: Option<PathBuf>,

    /// Print a single JSON snapshot of Windows/Linux system stats and exit.
    #[arg(long = "stats-once")]
    stats_once: bool,

    /// Stream lightweight Windows/Linux system stats & alarm alerts every N seconds.
    #[arg(long = "stats-watch")]
    stats_watch: Option<u64>,

    /// Include top processes by memory when printing stats snapshots.
    #[arg(long = "stats-procs")]
    stats_procs: bool,

    /// Print rolling analytics summary and active alarm counts.
    #[arg(long = "stats-summary")]
    stats_summary: bool,

    /// Export a stats snapshot as `json` or `csv`.
    #[arg(long = "stats-export")]
    stats_export: Option<String>,

    /// List all configured per-metric alarm rules and thresholds.
    #[arg(long = "stats-alarms-list")]
    stats_alarms_list: bool,

    /// Optional webhook URL to forward fired/resolved alarms in --stats-watch mode.
    #[arg(long = "stats-webhook")]
    stats_webhook: Option<String>,

    /// Run a 1-token smoke test against Groq Cloud using GROQ_API_KEY and GROQ_MODEL.
    #[arg(long = "groq-test")]
    groq_test: bool,

    /// Emit and flush a synthetic test trace to verify LangSmith connectivity.
    #[arg(long = "langsmith-test")]
    langsmith_test: bool,

    /// Run offline golden-dataset agent evaluation cases from a JSON file and print summary.
    #[arg(long = "eval-file")]
    eval_file: Option<PathBuf>,

    /// List recent persisted session evaluation results from SQLite.
    #[arg(long = "eval-recent")]
    eval_recent: bool,

    /// List persisted cross-session episodic agent memories from SQLite.
    #[arg(long = "memory-list")]
    memory_list: bool,

    /// Plan-only mode: run diagnostics, scripts, rollback & 2nd-pass review without executing repairs.
    #[arg(long = "dry-run")]
    dry_run: bool,

    /// Print a single compact status-bar line for Waybar/Polybar/SketchyBar/tray tooltips and exit.
    #[arg(long = "status-line")]
    status_line: bool,

    /// Run a single golden-eval health check, persist scores, and exit non-zero on drift.
    #[arg(long = "health-check-once")]
    health_check_once: bool,

    /// Periodically run golden-eval health checks every N seconds and emit drift alarms.
    #[arg(long = "health-watch")]
    health_watch: Option<u64>,

    /// Path to golden evaluation dataset JSON used by --health-check-once / --health-watch.
    #[arg(long = "health-eval-file", default_value = "config/evals.golden.json")]
    health_eval_file: PathBuf,

    /// Minimum acceptable mean evaluator score (0.0..=1.0) before firing a health drift alarm.
    #[arg(long = "health-min-score", default_value_t = 0.75)]
    health_min_score: f64,
}

fn parse_inject_exits(raw_values: &[String]) -> Result<HashMap<usize, i32>> {
    let mut map = HashMap::new();
    for item in raw_values {
        let Some((phase_str, code_str)) = item.split_once(':') else {
            bail!("Invalid --inject-exit '{item}'; expected <phase>:<code_int>.");
        };
        let phase: usize = phase_str.parse()?;
        let code: i32 = code_str.parse()?;
        map.insert(phase, code);
    }
    Ok(map)
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
    let Ok(handle) = (unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }) else {
        return false;
    };
    let rc = unsafe { WaitForSingleObject(handle, 0) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    rc != WAIT_OBJECT_0
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(any(windows, unix)))]
fn is_pid_alive(_pid: u32) -> bool {
    true
}

async fn run_mock_diagnostic(
    issue: &str,
    db_path: PathBuf,
    inject_exits: HashMap<usize, i32>,
    resume_thread_id: Option<&str>,
    dry_run: bool,
) -> Result<i32> {
    let db_mgr = DatabaseManager::new(Some(db_path))?;
    let crash_lock = db_mgr.check_crash_lock(resume_thread_id)?;
    if crash_lock.locked {
        if let Some(orph) = crash_lock.orphaned_session {
            eprintln!(
                "[CrashLock] Orphaned active session detected (thread_id={}). Resume with --resume-session or reconcile before starting a new session.",
                orph.thread_id
            );
            return Ok(2);
        }
    }

    let thread_id = if let Some(tid) = resume_thread_id {
        unregister_reboot_task(true);
        if db_mgr.get_session(tid)?.is_none() {
            eprintln!("[Resume] Session '{tid}' not found in database.");
            return Ok(1);
        }
        tid.to_string()
    } else {
        let tid = format!("mock-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let title: String = issue.chars().take(80).collect();
        db_mgr.create_session(
            &tid,
            &title,
            "mock",
            "mock-troubleshooter",
            Some(issue),
            "active",
        )?;
        tid
    };

    let mut deps = RuntimeDependencies::default();
    deps.mock_mode = true;
    deps.auto_approve_verification = true;
    deps.inject_exits = inject_exits;
    deps.phase_timeout = 10.0;
    deps.dry_run = dry_run;

    let on_event: kestrel::graph::RunnerEventCallback = Arc::new(|ev_type, payload| {
        Box::pin(async move {
            if ev_type == "node_complete" {
                let node = payload.get("node").and_then(|v| v.as_str()).unwrap_or("");
                println!("[Node] {node}");
            } else if ev_type == "paused" {
                let node = payload.get("node").and_then(|v| v.as_str()).unwrap_or("");
                let reason = payload.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                println!("[Paused] node={node} reason={reason}");
            }
        })
    });

    let runner = GraphRunner::new(Some(db_mgr.clone()), Some(on_event));

    let initial_state = if resume_thread_id.is_some() {
        let _ = prepare_post_reboot_resume(&db_mgr, &thread_id, None)?;
        None
    } else {
        let mut s = TroubleshooterState::new(&thread_id, issue);
        s.web_search_enabled = false;
        Some(s)
    };

    let outcome = runner
        .run(initial_state, &thread_id, &deps, DEFAULT_RECURSION_LIMIT)
        .await?;

    let session_dir = get_session_dir(&thread_id, None);
    let journal_state = PhaseJournal::new(session_dir).read_phase();

    if outcome.status == "reboot_requested" {
        let phase = journal_state
            .get("phase")
            .and_then(|v| v.as_u64())
            .unwrap_or(1);
        println!("[Reboot] Session {thread_id} staged reboot handshake at phase {phase}.");
        let _ = db_mgr.reconcile_orphaned_session(&thread_id, "archive");
        return Ok(0);
    }

    let rb_succeeded = outcome
        .final_state
        .rollback_output
        .as_ref()
        .and_then(|o| o.get("succeeded"))
        .and_then(|v| v.as_bool())
        == Some(true);
    if rb_succeeded {
        println!("[Rollback] Automatic rollback restored state cleanly for session {thread_id}.");
        let _ = db_mgr.reconcile_orphaned_session(&thread_id, "archive");
        return Ok(0);
    }

    if outcome.final_state.problem_resolved && outcome.final_state.approved_by_user == Some(true) {
        println!("[Solved] Issue resolved and verified for session {thread_id}.");
        let _ = db_mgr.update_session_status(&thread_id, "completed", None, None);
        return Ok(0);
    }

    println!(
        "[Ended] status={} resolved={}",
        outcome.status, outcome.final_state.problem_resolved
    );
    let _ = db_mgr.reconcile_orphaned_session(&thread_id, "archive");
    Ok(1)
}

fn main() -> Result<()> {
    // Load .env and apply --storage-dir before starting the multi-threaded Tokio runtime
    // so std::env::set_var cannot race with worker threads.
    load_dotenv_if_present();
    let cli = Cli::parse();

    if let Some(ref storage) = cli.storage_dir {
        std::env::set_var("KESTREL_STORAGE_DIR", storage);
        std::env::set_var("FIXAI_STORAGE_DIR", storage);
    }

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async_main(cli))
}

async fn async_main(cli: Cli) -> Result<()> {
    if cli.groq_test {
        let model = resolve_groq_model();
        let base_url = resolve_groq_base_url();
        let res = arun_smoke_test("cloud", &model, "groq", "", &base_url, None, 20).await;
        println!("{}", serde_json::to_string_pretty(&res)?);
        if !res.ok {
            std::process::exit(1);
        }
        return Ok(());
    }

    if cli.langsmith_test {
        let cfg = match kestrel::langsmith::langsmith_config_from_env(true) {
            Ok(Some(c)) => c,
            Ok(None) => {
                let err = serde_json::json!({
                    "ok": false,
                    "error": "No LangSmith API key found in OS Credential Manager (langsmith) or LANGSMITH_API_KEY."
                });
                println!("{}", serde_json::to_string_pretty(&err)?);
                std::process::exit(1);
            }
            Err(e) => {
                let err = serde_json::json!({"ok": false, "error": e.to_string()});
                println!("{}", serde_json::to_string_pretty(&err)?);
                std::process::exit(1);
            }
        };
        let tracer = Arc::new(kestrel::langsmith::LangSmithTracer::new(cfg)?);
        let res = tracer.test_connectivity().await;
        tracer.shutdown().await;
        println!("{}", serde_json::to_string_pretty(&res)?);
        if !res.ok {
            std::process::exit(1);
        }
        return Ok(());
    }

    let is_dev = cli.dev || std::env::var("NODE_ENV").as_deref() == Ok("development");
    let default_level = if is_dev { "debug" } else { "info" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_level)),
        )
        .init();

    let read_only_cli = cli.eval_recent
        || cli.memory_list
        || cli.status_line
        || cli.stats_once
        || cli.stats_alarms_list
        || cli.stats_summary
        || cli.stats_export.is_some();
    if !read_only_cli {
        kestrel::langsmith::init_langsmith_from_env(is_dev);
    }

    let db_path = cli.db_path.unwrap_or_else(|| {
        if cli.mock_issue.is_some() {
            get_app_data_dir().join("mock_fixai.db")
        } else {
            get_default_db_path()
        }
    });
    let inject_exits = parse_inject_exits(&cli.inject_exits)?;

    if let Some(ref issue) = cli.mock_issue {
        let code = run_mock_diagnostic(
            issue,
            db_path,
            inject_exits,
            cli.resume_session.as_deref(),
            cli.dry_run,
        )
        .await?;
        kestrel::langsmith::shutdown_global_tracer().await;
        std::process::exit(code);
    }

    let db_mgr = DatabaseManager::new(Some(db_path.clone()))?;
    if let Some(ref eval_path) = cli.eval_file {
        let raw = std::fs::read_to_string(eval_path)?;
        let cases: Vec<kestrel::evaluators::EvalCase> = serde_json::from_str(&raw)?;
        let mut deps = RuntimeDependencies::default();
        deps.mock_mode = true;
        deps.auto_approve_verification = true;
        deps.phase_timeout = 10.0;
        deps.dry_run = cli.dry_run;
        let summary = kestrel::evaluators::run_eval_suite(&cases, &deps).await?;
        println!("{}", serde_json::to_string_pretty(&summary)?);
        kestrel::langsmith::shutdown_global_tracer().await;
        if summary.passed < summary.total {
            std::process::exit(1);
        }
        return Ok(());
    }

    if cli.eval_recent {
        let rows = db_mgr.list_eval_results(None, 50)?;
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    if cli.memory_list {
        let rows = db_mgr.list_agent_memory(None, None, 100)?;
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    if cli.status_line {
        let stats_svc = StatsService::new(StatsConfig::default(), Some(db_mgr));
        let _ = stats_svc.snapshot_now(false).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (snap, events) = stats_svc.snapshot_now(false).await;
        let status = if events.is_empty() {
            "OK".to_string()
        } else {
            format!("{} ALARM", events.len())
        };
        println!(
            "CPU {:.0}% | RAM {:.0}% | {}",
            snap.cpu.total_usage_pct, snap.memory.usage_pct, status
        );
        return Ok(());
    }

    if cli.health_check_once {
        let outcome = kestrel::stats::run_health_check_once(
            &cli.health_eval_file,
            cli.health_min_score,
            Some(&db_mgr),
        )
        .await?;
        println!("{}", serde_json::to_string_pretty(&outcome)?);
        kestrel::langsmith::shutdown_global_tracer().await;
        if !outcome.ok {
            std::process::exit(1);
        }
        return Ok(());
    }

    if let Some(secs) = cli.health_watch {
        let interval = Duration::from_secs(secs.max(10));
        let webhook_sink = cli
            .stats_webhook
            .as_ref()
            .map(|u| WebhookAlarmSink::new(u.clone(), Duration::from_secs(5)));
        let log_sink =
            JsonlFileAlarmSink::new(get_app_data_dir().join("logs").join("health_alarms.jsonl"));
        use kestrel::stats::AlarmSink;
        loop {
            let outcome = kestrel::stats::run_health_check_once(
                &cli.health_eval_file,
                cli.health_min_score,
                Some(&db_mgr),
            )
            .await?;
            println!(
                "[HealthCheck] ok={} passed={}/{} mean={:.3}",
                outcome.ok, outcome.passed_cases, outcome.total_cases, outcome.mean_score
            );
            if let Some(ref alarm) = outcome.alarm {
                TracingAlarmSink.notify(alarm).await;
                log_sink.notify(alarm).await;
                if let Some(ref wh) = webhook_sink {
                    wh.notify(alarm).await;
                }
            }
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = tokio::time::sleep(interval) => {}
            }
        }
        kestrel::langsmith::shutdown_global_tracer().await;
        return Ok(());
    }

    if cli.stats_once {
        let stats_svc = StatsService::new(StatsConfig::default(), Some(db_mgr));
        // Prime CPU/network/disk delta counters with a short pause for accurate rates.
        let _ = stats_svc.snapshot_now(false).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        let (snap, events) = stats_svc.snapshot_now(cli.stats_procs).await;
        println!("{}", serde_json::to_string_pretty(&snap)?);
        for ev in events {
            eprintln!("{}", ev.message);
        }
        return Ok(());
    }

    if cli.stats_alarms_list {
        let stats_svc = StatsService::new(StatsConfig::default(), Some(db_mgr));
        let statuses = stats_svc.list_alarm_statuses().await;
        println!("{}", serde_json::to_string_pretty(&statuses)?);
        return Ok(());
    }

    if cli.stats_summary {
        let stats_svc = StatsService::new(StatsConfig::default(), Some(db_mgr));
        let _ = stats_svc.snapshot_now(false).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = stats_svc.snapshot_now(false).await;
        let summary = stats_svc.summary().await;
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(());
    }

    if let Some(ref fmt) = cli.stats_export {
        let stats_svc = StatsService::new(StatsConfig::default(), Some(db_mgr));
        let _ = stats_svc.snapshot_now(false).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = stats_svc.snapshot_now(cli.stats_procs).await;
        let exported = stats_svc.export_history(fmt).await?;
        print!("{exported}");
        return Ok(());
    }

    if let Some(secs) = cli.stats_watch {
        let cfg = StatsConfig {
            interval: Duration::from_secs(secs.max(1)),
            include_processes_on_tick: cli.stats_procs,
            ..Default::default()
        };
        let stats_svc = StatsService::new(cfg, Some(db_mgr));
        stats_svc
            .add_alarm_sink(Arc::new(TracingAlarmSink))
            .await;
        let log_path = get_app_data_dir().join("logs").join("alarms.jsonl");
        stats_svc
            .add_alarm_sink(Arc::new(JsonlFileAlarmSink::new(log_path)))
            .await;
        if let Some(ref url) = cli.stats_webhook {
            stats_svc
                .add_alarm_sink(Arc::new(WebhookAlarmSink::new(
                    url.clone(),
                    Duration::from_secs(5),
                )))
                .await;
        }
        let cb: kestrel::stats::StatsEventCallback = Arc::new(|snap, events| {
            Box::pin(async move {
                if let Ok(line) = serde_json::to_string(&snap) {
                    println!("{line}");
                }
                for ev in events {
                    eprintln!("{}", ev.message);
                }
            })
        });
        stats_svc.start(Some(cb)).await;
        tokio::signal::ctrl_c().await?;
        stats_svc.stop().await;
        return Ok(());
    }

    if cli.resume_session.is_some() {
        unregister_reboot_task(false);
    }

    if cli.server || cli.port > 0 {
        #[cfg(windows)]
        let mut job = {
            let mut job = WindowsJobObject::new();
            job.assign_pid(std::process::id());
            job
        };

        let server = Arc::new(KestrelServer::new(
            Some(db_path),
            None,
            "127.0.0.1".to_string(),
            cli.port,
            None,
            false,
            cli.resume_session,
            None,
        )?);
        let (bound_port, accept_handle) = server.start().await?;
        println!("[Server] Listening on ws://127.0.0.1:{bound_port}");

        let srv_watch = Arc::clone(&server);
        let parent_pid = cli.parent_pid;
        #[cfg(unix)]
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        #[cfg(unix)]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
            _ = async move {
                loop {
                    if srv_watch.is_shutdown_requested() {
                        break;
                    }
                    if let Some(pid) = parent_pid {
                        if !is_pid_alive(pid) {
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            } => {}
        }
        #[cfg(not(unix))]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async move {
                loop {
                    if srv_watch.is_shutdown_requested() {
                        break;
                    }
                    if let Some(pid) = parent_pid {
                        if !is_pid_alive(pid) {
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            } => {}
        }

        server.stop().await;
        accept_handle.abort();
        kestrel::langsmith::shutdown_global_tracer().await;
        #[cfg(windows)]
        job.close();
        return Ok(());
    }

    let crash_lock = db_mgr.check_crash_lock(cli.resume_session.as_deref())?;
    if crash_lock.locked {
        if let Some(orph) = crash_lock.orphaned_session {
            eprintln!(
                "[CrashLock] Orphaned active session: {}. Use --resume-session <thread_id> to recover.",
                orph.thread_id
            );
            std::process::exit(2);
        }
    }

    println!("Kestrel Rust engine initialized. Pass --server for WebSocket IPC or --mock-issue for CLI diagnostics.");
    kestrel::langsmith::shutdown_global_tracer().await;
    Ok(())
}
