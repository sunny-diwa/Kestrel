import React, { useState } from 'react';

export function SettingsView({
  theme,
  onSetTheme,
  approvalMode,
  onSetApprovalMode,
  wsStatus,
  demoMode,
  onToggleDemo,
  onConnect,
  onDisconnect,
  settings,
}) {
  const [url, setUrl] = useState('ws://127.0.0.1:8765');
  const [token, setToken] = useState('');

  return (
    <div className="stack">
      <div className="card">
        <div className="card-header">
          <span className="card-title">Command Approval & Security Mode</span>
          <span className={`badge ${approvalMode === 'ask_every_command' ? 'warn' : 'ok'}`}>
            {approvalMode === 'ask_every_command' ? 'ask every command' : 'read auto / write approval'}
          </span>
        </div>
        <div className="muted" style={{ marginBottom: 10 }}>
          Every PowerShell command passes static banned-pattern guardrails, a conservative static read/write
          classifier, and an independent 2nd-pass LLM verification chat (without steering notes) that also
          explains what the command will do. Fail-closed: uncertain commands are treated as write.
        </div>
        <div className="mode-grid">
          <button
            type="button"
            className={`mode-card ${approvalMode === 'read_auto_write_approval' ? 'active' : ''}`}
            onClick={() => onSetApprovalMode('read_auto_write_approval')}
          >
            <div className="row" style={{ justifyContent: 'space-between', width: '100%' }}>
              <strong>Read Auto, Write Approval</strong>
              <span className="badge ok">Default</span>
            </div>
            <div className="muted">
              Runs commands automatically only when verified read-only by both static rules and the
              independent 2nd LLM pass. Every write or uncertain command pauses for approval with an
              explanation.
            </div>
          </button>

          <button
            type="button"
            className={`mode-card ${approvalMode === 'ask_every_command' ? 'active' : ''}`}
            onClick={() => onSetApprovalMode('ask_every_command')}
          >
            <div className="row" style={{ justifyContent: 'space-between', width: '100%' }}>
              <strong>Ask Every Command</strong>
              <span className="badge warn">Strictest</span>
            </div>
            <div className="muted">
              Requires explicit approval before every single read-only and write command. Shows the exact
              script, 2nd-pass LLM verdict, and plain-English explanation before anything executes.
            </div>
          </button>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <span className="card-title">Appearance</span>
          <span className="muted">Synced with Kestrel Rust themes</span>
        </div>
        <div className="theme-pills">
          {[
            { id: 'black', label: 'Black OLED' },
            { id: 'grey', label: 'Grey' },
            { id: 'light', label: 'Light' },
          ].map((t) => (
            <button
              key={t.id}
              className={`btn ${theme === t.id ? 'primary' : ''}`}
              onClick={() => onSetTheme(t.id)}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <span className="card-title">Rust Backend WebSocket Connection</span>
          <span className={`badge ${wsStatus === 'connected' ? 'ok' : demoMode ? 'info' : 'warn'}`}>
            {demoMode ? 'live demo' : wsStatus}
          </span>
        </div>
        <div className="row" style={{ marginBottom: 10 }}>
          <button
            className={`toggle ${demoMode ? 'on' : ''}`}
            onClick={onToggleDemo}
            aria-label="Toggle live demo mode"
          />
          <span>Use Live Demo Simulator (preview all stats, alarms, and workbench without backend)</span>
        </div>
        <div className="form-grid">
          <div>
            <div className="muted">WebSocket URL</div>
            <input className="input" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="ws://127.0.0.1:<port>" />
          </div>
          <div>
            <div className="muted">IPC Bearer Token (from .ipc_secret)</div>
            <input className="input" type="password" value={token} onChange={(e) => setToken(e.target.value)} placeholder="Paste token from .ipc_secret" />
          </div>
        </div>
        <div className="row">
          <button className="btn primary" onClick={() => onConnect(url, token)}>Connect</button>
          <button className="btn" onClick={onDisconnect}>Disconnect</button>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <span className="card-title">AI Engine Configuration</span>
        </div>
        <table>
          <tbody>
            <tr><td className="muted">Execution Mode</td><td>{settings?.execution_mode || 'cloud'}</td></tr>
            <tr><td className="muted">Provider</td><td>{settings?.selected_provider || '—'}</td></tr>
            <tr><td className="muted">Model</td><td>{settings?.selected_model || '—'}</td></tr>
            <tr><td className="muted">Web Search (Tavily)</td><td>{settings?.web_search_enabled ? 'Enabled' : 'Disabled'}</td></tr>
            <tr><td className="muted">Offline Tier</td><td>{settings?.offline_tier || '—'}</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  );
}
