import React, { useState } from 'react';

export function SettingsView({
  theme,
  onSetTheme,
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
          <span className="card-title">Appearance</span>
          <span className="muted">Synced with FixAI Rust themes</span>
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
