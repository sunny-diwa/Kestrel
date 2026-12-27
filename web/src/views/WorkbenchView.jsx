import React, { useState } from 'react';

export function WorkbenchView({
  messages,
  evidence,
  hypotheses,
  agentStatus,
  pendingQuestion,
  diagnosticFacts,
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
        <div className="card-header">
          <span className="card-title">Diagnostic Chat & Steering</span>
          <span className={`badge ${isBusy ? 'warn' : 'ok'}`}>{agentStatus}</span>
        </div>

        <div className="chat-messages">
          {messages.map((m, i) => (
            <div key={i} className={`bubble ${m.role}`}>
              {m.text}
            </div>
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

        {agentStatus === 'waiting_for_user' && (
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
