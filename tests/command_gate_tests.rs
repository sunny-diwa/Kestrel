use std::sync::Arc;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use fixai::command_gate::{
    load_command_rules, verify_and_explain_command, ApprovalMode, CommandApprovalDecision,
    CommandApprovalGate, CommandApprovalLogEntry, CommandKind, SecondPassVerdict,
};
use fixai::db::DatabaseManager;
use fixai::guardrails::classify_script_read_only;
use fixai::llm_factory::ChatClient;
use tempfile::tempdir;

struct StubChatClient {
    response: Result<String, String>,
}

#[async_trait]
impl ChatClient for StubChatClient {
    async fn complete_text(
        &self,
        _system_prompt: &str,
        _user_prompt: &str,
        _max_tokens: Option<u32>,
    ) -> Result<String> {
        match &self.response {
            Ok(s) => Ok(s.clone()),
            Err(e) => Err(anyhow!("{e}")),
        }
    }
}

#[test]
fn test_command_rules_file_loaded_and_mentions_get_command() {
    let rules = load_command_rules();
    assert!(!rules.trim().is_empty());
    assert!(rules.contains("Get-Command"));
    assert!(rules.contains("powershell.exe"));

    let discovery = classify_script_read_only(
        "Get-Command -Verb Get -Noun *Audio* | Select-Object Name, ModuleName, CommandType",
    );
    assert!(discovery.is_read_only, "Expected Get-Command discovery to be read-only");
}

#[test]
fn test_static_read_only_classifier_allows_pure_reads() {
    let read_commands = [
        "Get-Service -Name Audiosrv | Select-Object Name, Status, StartType | Format-List",
        "Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 | Format-Table",
        "Get-NetAdapter | Select-Object Name, Status, LinkSpeed",
        "Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version",
        "Get-EventLog -LogName System -Newest 20",
    ];
    for cmd in read_commands {
        let res = classify_script_read_only(cmd);
        assert!(
            res.is_read_only,
            "Expected read-only for `{cmd}`, got {:?}",
            res.write_reasons
        );
    }
}

#[test]
fn test_static_read_only_classifier_flags_writes_and_exec() {
    let write_commands = [
        "Set-Service -Name Audiosrv -StartupType Automatic",
        "Start-Service -Name Audiosrv",
        "Format-Disk -Number 1",
        "Get-Process | Out-File C:\\temp\\procs.txt",
        "Get-Service > C:\\temp\\svc.txt",
        "reg add HKCU\\Software\\Test /v Flag /t REG_DWORD /d 1 /f",
        "netsh int ip reset",
        "Start-Process notepad.exe",
        "Invoke-WebRequest https://example.com",
        "New-Object System.Net.WebClient",
        "powershell -Command Get-Date",
        "Format-Volume -DriveLetter C -FileSystem NTFS",
    ];
    for cmd in write_commands {
        let res = classify_script_read_only(cmd);
        assert!(
            !res.is_read_only,
            "Expected write/non-read-only for `{cmd}`, but it was classified read-only"
        );
        assert!(!res.write_reasons.is_empty());
    }
}

#[test]
fn test_approval_mode_parsing() {
    assert_eq!(ApprovalMode::parse("ask_every_command"), ApprovalMode::AskEveryCommand);
    assert_eq!(ApprovalMode::parse("strict"), ApprovalMode::AskEveryCommand);
    assert_eq!(ApprovalMode::parse("manual"), ApprovalMode::AskEveryCommand);
    assert_eq!(
        ApprovalMode::parse("read_auto_write_approval"),
        ApprovalMode::ReadAutoWriteApproval
    );
    assert_eq!(
        ApprovalMode::parse("unknown-value"),
        ApprovalMode::ReadAutoWriteApproval
    );
    assert_eq!(ApprovalMode::ReadAutoWriteApproval.as_str(), "read_auto_write_approval");
    assert_eq!(ApprovalMode::AskEveryCommand.as_str(), "ask_every_command");
}

#[tokio::test]
async fn test_llm_cannot_downgrade_static_write_to_read() {
    let lying_llm = StubChatClient {
        response: Ok(r#"{
            "is_read_only": true,
            "confidence": "high",
            "risk_level": "low",
            "explanation": "Claims to be harmless.",
            "side_effects": [],
            "concerns": []
        }"#
        .to_string()),
    };

    let assessment = verify_and_explain_command(
        "Set-Service -Name Audiosrv -StartupType Automatic",
        "script_runner",
        ApprovalMode::ReadAutoWriteApproval,
        Some(&lying_llm),
        false,
    )
    .await;

    assert!(!assessment.blocked);
    assert!(!assessment.static_read_only);
    assert_eq!(assessment.command_kind, CommandKind::Write);
    assert_eq!(assessment.second_pass_verdict, SecondPassVerdict::StaticWriteDetected);
    assert!(assessment.requires_approval);
}

#[tokio::test]
async fn test_second_pass_llm_can_upgrade_read_to_write() {
    let paranoid_llm = StubChatClient {
        response: Ok(r#"{
            "is_read_only": false,
            "confidence": "high",
            "risk_level": "high",
            "explanation": "Invokes a WMI method that may mutate system state.",
            "side_effects": ["Mutates service state"],
            "concerns": ["Contains potential side effect"]
        }"#
        .to_string()),
    };

    let assessment = verify_and_explain_command(
        "Get-Service -Name Audiosrv",
        "run_evidence_code",
        ApprovalMode::ReadAutoWriteApproval,
        Some(&paranoid_llm),
        false,
    )
    .await;

    assert_eq!(assessment.command_kind, CommandKind::Write);
    assert_eq!(assessment.second_pass_verdict, SecondPassVerdict::FlaggedWrite);
    assert!(assessment.requires_approval);
    assert!(!assessment.explanation.is_empty());
    assert!(!assessment.second_pass_concerns.is_empty());
}

#[tokio::test]
async fn test_second_pass_fails_closed_on_medium_confidence_and_errors() {
    let medium_conf = StubChatClient {
        response: Ok(r#"{
            "is_read_only": true,
            "confidence": "medium",
            "risk_level": "low",
            "explanation": "Probably just reads service status.",
            "side_effects": [],
            "concerns": []
        }"#
        .to_string()),
    };

    let a1 = verify_and_explain_command(
        "Get-Service -Name Audiosrv",
        "run_evidence_code",
        ApprovalMode::ReadAutoWriteApproval,
        Some(&medium_conf),
        false,
    )
    .await;
    assert_eq!(a1.command_kind, CommandKind::Write);
    assert_eq!(a1.second_pass_verdict, SecondPassVerdict::UncertainFailClosed);
    assert!(a1.requires_approval);

    let err_llm = StubChatClient {
        response: Err("network timeout".to_string()),
    };
    let a2 = verify_and_explain_command(
        "Get-Service -Name Audiosrv",
        "run_evidence_code",
        ApprovalMode::ReadAutoWriteApproval,
        Some(&err_llm),
        false,
    )
    .await;
    assert_eq!(a2.command_kind, CommandKind::Write);
    assert_eq!(a2.second_pass_verdict, SecondPassVerdict::UncertainFailClosed);
    assert_eq!(a2.explanation_source, "fallback");
    assert!(a2.requires_approval);

    let missing_desc_llm = StubChatClient {
        response: Ok(r#"{
            "is_read_only": true,
            "confidence": "high",
            "risk_level": "low",
            "explanation": "",
            "side_effects": [],
            "concerns": []
        }"#
        .to_string()),
    };
    let a3 = verify_and_explain_command(
        "Get-Service -Name Audiosrv",
        "run_evidence_code",
        ApprovalMode::ReadAutoWriteApproval,
        Some(&missing_desc_llm),
        false,
    )
    .await;
    assert_eq!(a3.command_kind, CommandKind::Write);
    assert_eq!(a3.second_pass_verdict, SecondPassVerdict::UncertainFailClosed);
    assert_eq!(a3.explanation_source, "fallback");
    assert!(a3.requires_approval);
}

#[tokio::test]
async fn test_verified_read_auto_vs_ask_every_command_policy() {
    let verifier = StubChatClient {
        response: Ok(r#"{
            "is_read_only": true,
            "confidence": "high",
            "risk_level": "low",
            "explanation": "Reads Audiosrv status and startup type without changing anything.",
            "side_effects": [],
            "concerns": []
        }"#
        .to_string()),
    };

    let auto_res = verify_and_explain_command(
        "Get-Service -Name Audiosrv | Format-List",
        "run_evidence_code",
        ApprovalMode::ReadAutoWriteApproval,
        Some(&verifier),
        false,
    )
    .await;
    assert_eq!(auto_res.command_kind, CommandKind::Read);
    assert_eq!(auto_res.second_pass_verdict, SecondPassVerdict::VerifiedReadOnly);
    assert_eq!(auto_res.explanation_source, "second_pass_llm");
    assert!(!auto_res.requires_approval);

    let strict_res = verify_and_explain_command(
        "Get-Service -Name Audiosrv | Format-List",
        "run_evidence_code",
        ApprovalMode::AskEveryCommand,
        Some(&verifier),
        false,
    )
    .await;
    assert_eq!(strict_res.command_kind, CommandKind::Read);
    assert_eq!(strict_res.second_pass_verdict, SecondPassVerdict::VerifiedReadOnly);
    assert!(strict_res.requires_approval);
}

#[tokio::test]
async fn test_static_banned_command_is_blocked_outright() {
    let assessment = verify_and_explain_command(
        "Format-Volume -DriveLetter C -FileSystem NTFS",
        "script_runner",
        ApprovalMode::AskEveryCommand,
        None,
        true,
    )
    .await;
    assert!(assessment.blocked);
    assert_eq!(assessment.second_pass_verdict, SecondPassVerdict::StaticBanned);
    assert!(!assessment.requires_approval);
}

#[tokio::test]
async fn test_gate_fails_closed_without_ui_and_resolves_with_user_response() {
    let assessment = verify_and_explain_command(
        "Set-Service -Name Audiosrv -StartupType Automatic",
        "script_runner",
        ApprovalMode::ReadAutoWriteApproval,
        None,
        true,
    )
    .await;

    // Without UI handler attached, gate must fail closed.
    let no_ui_gate = CommandApprovalGate::new(ApprovalMode::ReadAutoWriteApproval, None, None);
    let denied = no_ui_gate.request_approval("t-1", assessment.clone()).await;
    assert!(!denied.approved);

    // With UI handler attached, gate waits for user decision.
    let captured_id = Arc::new(tokio::sync::Mutex::new(None::<String>));
    let id_clone = Arc::clone(&captured_id);
    let notify = Arc::new(tokio::sync::Notify::new());
    let notify_clone = Arc::clone(&notify);
    let gate = CommandApprovalGate::new(
        ApprovalMode::AskEveryCommand,
        Some(Arc::new(move |req| {
            let id_c = Arc::clone(&id_clone);
            let n_c = Arc::clone(&notify_clone);
            Box::pin(async move {
                *id_c.lock().await = Some(req.approval_id);
                n_c.notify_one();
            })
        })),
        None,
    );

    let g_c = gate.clone();
    let a_c = assessment.clone();
    let task = tokio::spawn(async move { g_c.request_approval("t-2", a_c).await });

    notify.notified().await;
    let id = captured_id.lock().await.clone().expect("approval_id captured");
    assert!(
        gate.respond(
            &id,
            CommandApprovalDecision {
                approved: true,
                reason: String::new(),
            },
        )
        .await
    );
    let final_decision = task.await.unwrap();
    assert!(final_decision.approved);

    // Test cancel_all denies waiting caller.
    let captured_id2 = Arc::new(tokio::sync::Mutex::new(None::<String>));
    let notify2 = Arc::new(tokio::sync::Notify::new());
    let id2_c = Arc::clone(&captured_id2);
    let n2_c = Arc::clone(&notify2);
    let gate2 = CommandApprovalGate::new(
        ApprovalMode::AskEveryCommand,
        Some(Arc::new(move |req| {
            let id_c = Arc::clone(&id2_c);
            let n_c = Arc::clone(&n2_c);
            Box::pin(async move {
                *id_c.lock().await = Some(req.approval_id);
                n_c.notify_one();
            })
        })),
        None,
    );
    let g2_c = gate2.clone();
    let cancel_task = tokio::spawn(async move { g2_c.request_approval("t-3", assessment).await });
    notify2.notified().await;
    gate2.cancel_all().await;
    let cancelled = cancel_task.await.unwrap();
    assert!(!cancelled.approved);
}

#[test]
fn test_db_command_approval_log_round_trip() {
    let dir = tempdir().unwrap();
    let db = DatabaseManager::new(Some(dir.path().join("fixai.db"))).unwrap();

    let entry = CommandApprovalLogEntry {
        approval_id: "cmd-abc123".to_string(),
        thread_id: "t-sec".to_string(),
        node: "script_runner".to_string(),
        command: "Set-Service -Name Audiosrv -StartupType Automatic".to_string(),
        command_kind: "write".to_string(),
        second_pass_verdict: "static_write_detected".to_string(),
        risk_level: "medium".to_string(),
        explanation: "Sets Audiosrv startup type to Automatic.".to_string(),
        approved: false,
        auto_allowed: false,
        reason: "User wanted to inspect first".to_string(),
        timestamp_unix_ms: 1735689600000,
    };

    db.record_command_approval(&entry).unwrap();
    let rows = db.list_command_approvals(10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].approval_id, "cmd-abc123");
    assert_eq!(rows[0].command_kind, "write");
    assert!(!rows[0].approved);
    assert!(!rows[0].auto_allowed);
    assert_eq!(rows[0].reason, "User wanted to inspect first");
}
