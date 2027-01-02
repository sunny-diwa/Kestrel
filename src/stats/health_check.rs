//! Lightweight scheduled agent health checks and score-drift alerts.
//!
//! Runs a golden evaluation dataset (e.g. `config/evals.golden.json`) in mock mode,
//! stores per-case results in SQLite `eval_results`, and emits an `AlarmEvent` through
//! existing `AlarmSink`s if pass rate drops below 100% or mean score falls below threshold.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::db::DatabaseManager;
use crate::evaluators::{persist_and_publish_evals, run_eval_suite, EvalCase, EvalSuiteSummary};
use crate::nodes::RuntimeDependencies;

use super::alarms::{AlarmEvent, AlarmSeverity};
use super::metrics::MetricKind;

/// Configuration for periodic/on-demand agent health checks.
#[derive(Debug, Clone)]
pub struct HealthCheckConfig {
    pub eval_file: PathBuf,
    pub min_mean_score: f64,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            eval_file: PathBuf::from("config/evals.golden.json"),
            min_mean_score: 0.75,
        }
    }
}

/// Summary of a single scheduled health-check run plus any emitted drift alarm.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckOutcome {
    pub ok: bool,
    pub pass_rate: f64,
    pub mean_score: f64,
    pub min_mean_score: f64,
    pub total_cases: usize,
    pub passed_cases: usize,
    pub alarm: Option<AlarmEvent>,
    pub summary: EvalSuiteSummary,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Run the golden eval dataset once, persist results, and produce an `AlarmEvent` on drift.
pub async fn run_health_check_once(
    eval_file: &Path,
    min_mean_score: f64,
    db: Option<&DatabaseManager>,
) -> Result<HealthCheckOutcome> {
    if !min_mean_score.is_finite() || !(0.0..=1.0).contains(&min_mean_score) {
        anyhow::bail!("min_mean_score must be a finite number in 0.0..=1.0");
    }
    let path_owned = eval_file.to_path_buf();
    let raw = tokio::task::spawn_blocking(move || std::fs::read_to_string(&path_owned)).await??;
    let cases: Vec<EvalCase> = serde_json::from_str(&raw)?;
    if cases.is_empty() {
        anyhow::bail!("Eval file contains zero cases; refusing vacuous pass.");
    }
    let mut deps = RuntimeDependencies::default();
    deps.mock_mode = true;
    deps.auto_approve_verification = true;
    deps.phase_timeout = 10.0;

    let summary = run_eval_suite(&cases, &deps).await?;
    for c in &summary.cases {
        persist_and_publish_evals(&c.report, db).await;
    }

    let ok = summary.total > 0
        && summary.passed == summary.total
        && summary.mean_score.is_finite()
        && summary.mean_score >= min_mean_score;
    let alarm = if ok {
        None
    } else {
        let severity = if summary.passed < summary.total {
            AlarmSeverity::Critical
        } else {
            AlarmSeverity::Warning
        };
        let msg = format!(
            "HEALTH DRIFT [{:?}]: passed {}/{} golden cases, mean score {:.2} (min {:.2})",
            severity, summary.passed, summary.total, summary.mean_score, min_mean_score
        );
        Some(AlarmEvent {
            rule_id: "agent_health_drift".to_string(),
            metric: MetricKind::CpuUsagePct, // placeholder enum tag for generic alarm dispatch
            kind: "firing".to_string(),
            severity,
            value: summary.mean_score * 100.0,
            threshold: min_mean_score * 100.0,
            unit: "%".to_string(),
            message: msg,
            timestamp_unix_ms: now_ms(),
        })
    };

    Ok(HealthCheckOutcome {
        ok,
        pass_rate: summary.pass_rate,
        mean_score: summary.mean_score,
        min_mean_score,
        total_cases: summary.total,
        passed_cases: summary.passed,
        alarm,
        summary,
    })
}
