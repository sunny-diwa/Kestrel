import React, { useState } from 'react';

function verdictMeta(verdict) {
  switch (verdict) {
    case 'verified_read_only':
      return { label: '2nd LLM: Verified Read-Only', cls: 'ok' };
    case 'flagged_write':
      return { label: '2nd LLM: Flagged Write', cls: 'warn' };
    case 'external_exposure':
      return { label: 'CRITICAL: Opens External Exposure', cls: 'crit' };
    case 'uncertain_fail_closed':
      return { label: '2nd LLM: Uncertain (Fail-Closed)', cls: 'warn' };
    case 'static_write_detected':
      return { label: 'Static Write Detected', cls: 'warn' };
    case 'static_banned':
      return { label: 'Static Guardrail Banned', cls: 'crit' };
    default:
      return { label: verdict || 'Pending', cls: '' };
  }
}

function CommandApprovalCard({ req, onDecision }) {
  const [reason, setReason] = useState('');
  const isRead = req.command_kind === 'read';
  const verdict = verdictMeta(req.second_pass_verdict);
  const risk = (req.risk_level || 'medium').toLowerCase();
  const riskCls = risk === 'critical' || risk === 'high' ? 'crit' : risk === 'medium' ? 'warn' : 'ok';
  const concerns = [
    ...(Array.isArray(req.second_pass_concerns) ? req.second_pass_concerns : []),
    ...(Array.isArray(req.static_write_reasons) ? req.static_write_reasons : []),
  ];
  const uniqueConcerns = [...new Set(concerns)];

  return (
    <div className={`approval-card ${isRead ? 'read' : risk === 'critical' ? 'critical' : 'write'}`}>
      <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap' }}>
        <strong style={{ fontSize: 12.5 }}>
          Command Approval Required
          {req.node ? <span className="muted" style={{ fontWeight: 400 }}> · {req.node}</span> : null}
        </strong>
        <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
          <span className={`badge ${isRead ? 'kind-read' : 'kind-write'}`}>
            {isRead ? 'READ' : 'WRITE'}
          </span>
          <span className={`badge ${riskCls}`}>risk: {risk}</span>
          <span className={`badge ${verdict.cls}`}>{verdict.label}</span>
        </div>
      </div>

      <div className="approval-expl">
        <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4, flexWrap: 'wrap' }}>
          <div className="muted" style={{ fontSize: 11, fontWeight: 600, textTransform: 'uppercase' }}>
            What this command will do
          </div>
          <span
            className={`badge ${
              req.explanation_source === 'second_pass_llm'
                ? 'info'
                : req.explanation_source === 'guardrail'
                ? 'crit'
                : 'warn'
            }`}
            style={{ fontSize: 10 }}
          >
            {req.explanation_source === 'second_pass_llm'
              ? 'Written by 2nd verify agent'
              : req.explanation_source === 'guardrail'
              ? 'Static guardrail'
              : req.explanation_source === 'fallback'
              ? 'Fallback summary (2nd verify agent unavailable)'
              : 'Unverified explanation source'}
          </span>
        </div>
        <div>{req.explanation || 'No explanation provided.'}</div>
        {Array.isArray(req.side_effects) && req.side_effects.length > 0 && (
          <ul className="approval-list">
            {req.side_effects.map((ef, idx) => (
              <li key={idx}>{ef}</li>
            ))}
          </ul>
        )}
      </div>

      {req.opens_external_surface && (
        <div className="exposure-banner">
          <strong style={{ color: 'var(--crit)', fontSize: 11.5, textTransform: 'uppercase' }}>
            Warning: Opens External Attack Surface / Weakens Defenses
          </strong>
          {req.exposure_scope && (
            <div style={{ marginTop: 4 }}><strong>Scope:</strong> {req.exposure_scope}</div>
          )}
          {req.why_no_safer_alternative && (
            <div style={{ marginTop: 3 }}><strong>Why last resort:</strong> {req.why_no_safer_alternative}</div>
          )}
          {Array.isArray(req.exposure_reasons) && req.exposure_reasons.length > 0 && (
            <ul className="approval-list">
              {req.exposure_reasons.map((r, idx) => (
                <li key={idx}>{r}</li>
              ))}
            </ul>
          )}
          {Array.isArray(req.reclose_commands) && req.reclose_commands.length > 0 && (
            <div className="reclose-box" style={{ marginTop: 6 }}>
              <strong style={{ color: 'var(--ok)', fontSize: 11, textTransform: 'uppercase' }}>
                Paired re-close / re-harden commands (tracked for cleanup)
              </strong>
              <pre className="code-block" style={{ marginTop: 4 }}>{req.reclose_commands.join('\n')}</pre>
            </div>
          )}
        </div>
      )}

      {uniqueConcerns.length > 0 && (
        <div className="approval-concerns">
          <strong style={{ fontSize: 11, textTransform: 'uppercase' }}>Verification Notes / Concerns</strong>
          <ul className="approval-list" style={{ color: 'inherit' }}>
            {uniqueConcerns.map((c, idx) => (
              <li key={idx}>{c}</li>
            ))}
          </ul>
        </div>
      )}

      <div>
        <div className="muted" style={{ fontSize: 11, marginBottom: 2 }}>
          Exact PowerShell command
        </div>
        <pre className="code-block" style={{ marginTop: 2 }}>{req.command}</pre>
      </div>

      <div className="row" style={{ flexWrap: 'wrap' }}>
        <input
          className="input"
          style={{ flex: 1, minWidth: 160 }}
          placeholder="Optional denial reason..."
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
        <button
          type="button"
          className="btn approve"
          onClick={() => onDecision(req.approval_id, true, '')}
        >
          Approve &amp; Run
        </button>
        <button
          type="button"
          className="btn danger"
          onClick={() => onDecision(req.approval_id, false, reason.trim() || 'Denied by user')}
        >
          Deny
        </button>
      </div>
    </div>
  );
}

export function WorkbenchView({
  messages,
  evidence,
  hypotheses,
  agentStatus,
  pendingQuestion,
  diagnosticFacts,
  approvalMode,
  onSetApprovalMode,
  pendingApprovals,
  approvalHistory,
  openExposures = [],
  onCloseExposure,
  onApprovalDecision,
  onSendMessage,
  onStartDiagnostic,
  onStop,
  onResume,
  onAnswerQuestion,
}) {
  const [text, setText] = useState('');
  const isBusy = agentStatus === 'working' || agentStatus === 'running_script' || agentStatus === 'generating';

  const handleSend = (e) => {
    e.preventDefault();
    const cleaned = text.trim();
    if (!cleaned) return;
    if (agentStatus === 'idle' && messages.length <= 1) {
      onStartDiagnostic(cleaned);
    } else {
      onSendMessage(cleaned);
    }
    setText('');
  };

  return (
    <div className="workbench-grid">
      <div className="card chat-pane">
        <div className="card-header" style={{ flexWrap: 'wrap' }}>
          <div className="row">
            <span className="card-title">Diagnostic Chat & Steering</span>
            <span className={`badge ${isBusy ? 'warn' : pendingApprovals.length ? 'crit' : 'ok'}`}>
              {pendingApprovals.length ? `${pendingApprovals.length} awaiting approval` : agentStatus}
            </span>
          </div>
          <div className="mode-segmented" role="group" aria-label="Command approval mode">
            <button
              type="button"
              className={`mode-option ${approvalMode === 'read_auto_write_approval' ? 'active' : ''}`}
              onClick={() => onSetApprovalMode('read_auto_write_approval')}
              title="Auto-run only double-verified read-only commands; require approval for writes."
            >
              Read Auto
            </button>
            <button
              type="button"
              className={`mode-option ${approvalMode === 'ask_every_command' ? 'active' : ''}`}
              onClick={() => onSetApprovalMode('ask_every_command')}
              title="Require explicit user approval for every read and write command."
            >
              Ask Every Cmd
            </button>
          </div>
        </div>

        <div className="chat-messages">
          {messages.map((m, i) => (
            <div key={i} className={`bubble ${m.role}`}>
              {m.text}
            </div>
          ))}
          {pendingApprovals.map((req) => (
            <CommandApprovalCard
              key={req.approval_id}
              req={req}
              onDecision={onApprovalDecision}
            />
          ))}
          {pendingQuestion && (
            <div className="card" style={{ background: 'var(--surface-alt)' }}>
              <div style={{ marginBottom: 8 }}>{pendingQuestion.text}</div>
              <div className="row">
                {(pendingQuestion.buttons || []).map((b) => (
                  <button
                    key={b}
                    className="btn sm primary"
                    onClick={() => onAnswerQuestion(pendingQuestion.id, b)}
                  >
                    {b}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>

        {agentStatus === 'waiting_for_user' && !pendingApprovals.length && (
          <div className="row" style={{ marginBottom: 8 }}>
            <button className="btn sm primary" onClick={() => onResume(true)}>Resume With Changes</button>
            <button className="btn sm" onClick={() => onResume(false)}>Resume Without Changes</button>
          </div>
        )}

        <form className="chat-input-row" onSubmit={handleSend}>
          <input
            className="input"
            placeholder={isBusy ? 'Send steering guidance...' : 'Describe a Windows issue to troubleshoot...'}
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
          {isBusy ? (
            <button className="btn danger" type="button" onClick={onStop}>Stop</button>
          ) : (
            <button className="btn primary" type="submit">Send</button>
          )}
        </form>
      </div>

      <div className="stack" style={{ overflowY: 'auto' }}>
        <div className="card">
          <div className="card-header">
            <span className="card-title">Live Stats Diagnostic Context</span>
            <span className="badge info">bridge</span>
          </div>
          {diagnosticFacts.length ? (
            <div className="stack" style={{ gap: 4 }}>
              {diagnosticFacts.map((line, i) => (
                <div key={i} className="muted">{line}</div>
              ))}
            </div>
          ) : (
            <div className="muted">No active stats facts yet.</div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title">Open Network Exposures</span>
            <span className={`badge ${openExposures.length ? 'crit' : 'ok'}`}>
              {openExposures.length ? `${openExposures.length} open` : 'none open'}
            </span>
          </div>
          {openExposures.length ? (
            <div className="stack" style={{ gap: 6 }}>
              {openExposures.map((exp) => (
                <div key={exp.exposure_id} className="exposure-banner">
                  <div className="row" style={{ justifyContent: 'space-between' }}>
                    <strong style={{ fontSize: 12 }}>{exp.exposure_scope || exp.node}</strong>
                    <button
                      type="button"
                      className="btn sm danger"
                      onClick={() => onCloseExposure && onCloseExposure(exp.exposure_id)}
                    >
                      Run Re-Close
                    </button>
                  </div>
                  <pre className="code-block" style={{ fontSize: 10.5, padding: '5px 7px' }}>
                    {(exp.reclose_commands || []).join('\n')}
                  </pre>
                </div>
              ))}
            </div>
          ) : (
            <div className="muted">No temporary ports or weakened firewall rules are currently open.</div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title">Command Approval Audit Trail</span>
            <span className="muted">{approvalHistory.length}</span>
          </div>
          <div className="stack" style={{ gap: 6 }}>
            {approvalHistory.slice(0, 20).map((entry, idx) => {
              const isRead = entry.command_kind === 'read';
              const statusLabel = entry.auto_allowed ? 'Auto (Read)' : entry.approved ? 'Approved' : 'Denied';
              const statusCls = entry.auto_allowed ? 'info' : entry.approved ? 'ok' : 'crit';
              return (
                <div key={entry.approval_id || idx} className="approval-audit-item">
                  <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap' }}>
                    <div className="row" style={{ gap: 5 }}>
                      <span className={`badge ${isRead ? 'kind-read' : 'kind-write'}`}>
                        {isRead ? 'READ' : 'WRITE'}
                      </span>
                      <span className={`badge ${statusCls}`}>{statusLabel}</span>
                      <span className="muted">{entry.node}</span>
                    </div>
                    <span className="muted" style={{ fontSize: 11 }}>{entry.second_pass_verdict}</span>
                  </div>
                  <div style={{ fontSize: 12 }}>{entry.explanation}</div>
                  {entry.command && (
                    <pre className="code-block" style={{ marginTop: 2, fontSize: 10.5, padding: '5px 7px' }}>
                      {entry.command.length > 180 ? `${entry.command.slice(0, 180)}…` : entry.command}
                    </pre>
                  )}
                  {!entry.approved && entry.reason && (
                    <div className="muted" style={{ color: 'var(--crit)' }}>Reason: {entry.reason}</div>
                  )}
                </div>
              );
            })}
            {!approvalHistory.length && (
              <div className="muted">No commands evaluated yet.</div>
            )}
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title">Collected Evidence & Facts</span>
            <span className="muted">{evidence.length}</span>
          </div>
          <div className="stack" style={{ gap: 6 }}>
            {evidence.map((ev, i) => (
              <div key={i} style={{ padding: '7px 9px', borderRadius: 7, background: 'var(--surface-alt)' }}>
                <div className="row" style={{ justifyContent: 'space-between' }}>
                  <strong style={{ fontSize: 12 }}>{ev.task}</strong>
                  <span className="badge">{ev.category}</span>
                </div>
                <div className="muted">{ev.result_summary}</div>
              </div>
            ))}
            {!evidence.length && <div className="muted">No evidence collected yet.</div>}
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title">Hypotheses & Remediation Plans</span>
            <span className="muted">{hypotheses.length}</span>
          </div>
          <div className="stack" style={{ gap: 8 }}>
            {hypotheses.map((h, i) => (
              <div key={i} style={{ padding: 9, borderRadius: 7, background: 'var(--surface-alt)' }}>
                <div className="row" style={{ justifyContent: 'space-between' }}>
                  <strong style={{ fontSize: 12 }}>{h.text}</strong>
                  <span className={`badge ${h.status === 'succeeded' ? 'ok' : h.status === 'failed' || h.status === 'rejected' ? 'crit' : 'warn'}`}>
                    {h.status}
                  </span>
                </div>
                {(h.solutions || []).map((s, si) => (
                  <div key={si} style={{ marginTop: 6 }}>
                    <div className="row" style={{ justifyContent: 'space-between' }}>
                      <span style={{ fontSize: 12 }}>{s.text}</span>
                      <span className="badge">{s.status}</span>
                    </div>
                    {s.script && <pre className="code-block">{s.script}</pre>}
                    {s.output && <pre className="code-block">{s.output}</pre>}
                  </div>
                ))}
              </div>
            ))}
            {!hypotheses.length && <div className="muted">No active hypotheses yet.</div>}
          </div>
        </div>
      </div>
    </div>
  );
}
