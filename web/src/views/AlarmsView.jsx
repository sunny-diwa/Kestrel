import React, { useState } from 'react';
import {
  ALL_METRICS,
  formatMetricValue,
  formatTime,
  metricLabel,
} from '../lib/format.js';

export function AlarmsView({
  alarms,
  events,
  onToggleAlarm,
  onUpsertAlarm,
  onDeleteAlarm,
  onResetAlarms,
}) {
  const [form, setForm] = useState({
    id: '',
    metric: 'cpu_usage_pct',
    operator: 'above',
    threshold: 85,
    hysteresis: 5,
    sustain_samples: 3,
    cooldown_secs: 60,
    severity: 'warning',
    label: '',
  });

  const handleSubmit = (e) => {
    e.preventDefault();
    const id = form.id.trim() || `custom_${form.metric}_${Date.now()}`;
    onUpsertAlarm({
      id,
      metric: form.metric,
      operator: form.operator,
      threshold: Number(form.threshold),
      hysteresis: Number(form.hysteresis),
      sustain_samples: Number(form.sustain_samples),
      cooldown_secs: Number(form.cooldown_secs),
      severity: form.severity,
      enabled: true,
      label: form.label.trim() || `Custom ${metricLabel(form.metric)}`,
    });
    setForm((prev) => ({ ...prev, id: '', label: '' }));
  };

  return (
    <div className="stack">
      <div className="card">
        <div className="card-header">
          <div>
            <span className="card-title">Per-Metric Alarm Rules</span>
            <div className="muted">{alarms.length} configured rules across all system metrics</div>
          </div>
          <button className="btn sm" onClick={onResetAlarms}>Reset Defaults</button>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>On</th>
                <th>Metric</th>
                <th>Label</th>
                <th>Condition</th>
                <th>Live</th>
                <th>State</th>
                <th>Severity</th>
                <th>Sustain / Cooldown</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {alarms.map((a) => (
                <tr key={a.id}>
                  <td>
                    <button
                      className={`toggle ${a.enabled ? 'on' : ''}`}
                      onClick={() => onToggleAlarm(a.id, !a.enabled)}
                      aria-label={`Toggle ${a.label}`}
                    />
                  </td>
                  <td><strong>{metricLabel(a.metric)}</strong></td>
                  <td className="muted">{a.label}</td>
                  <td>
                    {a.operator === 'below' ? '≤' : '≥'} {formatMetricValue(a.metric, a.threshold)}
                  </td>
                  <td>{formatMetricValue(a.metric, a.last_value)}</td>
                  <td>
                    <span className={`badge ${a.state || 'ok'}`}>{a.state || 'ok'}</span>
                  </td>
                  <td>
                    <span className={`badge ${a.severity}`}>{a.severity}</span>
                  </td>
                  <td className="muted">
                    {a.sustain_samples} samples / {a.cooldown_secs}s
                  </td>
                  <td>
                    <button className="btn sm danger" onClick={() => onDeleteAlarm(a.id)}>Delete</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <span className="card-title">Add / Update Alarm Rule</span>
        </div>
        <form onSubmit={handleSubmit}>
          <div className="form-grid">
            <div>
              <div className="muted">Metric</div>
              <select className="select" value={form.metric} onChange={(e) => setForm({ ...form, metric: e.target.value })}>
                {ALL_METRICS.map((m) => (
                  <option key={m} value={m}>{metricLabel(m)}</option>
                ))}
              </select>
            </div>
            <div>
              <div className="muted">Operator</div>
              <select className="select" value={form.operator} onChange={(e) => setForm({ ...form, operator: e.target.value })}>
                <option value="above">Above (≥)</option>
                <option value="below">Below (≤)</option>
              </select>
            </div>
            <div>
              <div className="muted">Threshold</div>
              <input className="input" type="number" step="any" value={form.threshold} onChange={(e) => setForm({ ...form, threshold: e.target.value })} />
            </div>
            <div>
              <div className="muted">Hysteresis</div>
              <input className="input" type="number" step="any" value={form.hysteresis} onChange={(e) => setForm({ ...form, hysteresis: e.target.value })} />
            </div>
            <div>
              <div className="muted">Sustain Samples</div>
              <input className="input" type="number" min="1" value={form.sustain_samples} onChange={(e) => setForm({ ...form, sustain_samples: e.target.value })} />
            </div>
            <div>
              <div className="muted">Cooldown (s)</div>
              <input className="input" type="number" min="0" value={form.cooldown_secs} onChange={(e) => setForm({ ...form, cooldown_secs: e.target.value })} />
            </div>
            <div>
              <div className="muted">Severity</div>
              <select className="select" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
                <option value="info">Info</option>
                <option value="warning">Warning</option>
                <option value="critical">Critical</option>
              </select>
            </div>
            <div>
              <div className="muted">Label</div>
              <input className="input" placeholder="e.g. Memory leak guard" value={form.label} onChange={(e) => setForm({ ...form, label: e.target.value })} />
            </div>
          </div>
          <button className="btn primary" type="submit">Save Alarm Rule</button>
        </form>
      </div>

      <div className="card">
        <div className="card-header">
          <span className="card-title">Alarm Event History</span>
          <span className="muted">{events.length} recent events</span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Time</th><th>Type</th><th>Severity</th><th>Metric</th><th>Message</th></tr>
            </thead>
            <tbody>
              {events.map((ev, idx) => (
                <tr key={`${ev.rule_id}-${ev.timestamp_unix_ms}-${idx}`}>
                  <td className="muted">{formatTime(ev.timestamp_unix_ms)}</td>
                  <td>
                    <span className={`badge ${ev.kind === 'resolved' ? 'ok' : 'firing'}`}>{ev.kind}</span>
                  </td>
                  <td><span className={`badge ${ev.severity}`}>{ev.severity}</span></td>
                  <td>{metricLabel(ev.metric)}</td>
                  <td>{ev.message}</td>
                </tr>
              ))}
              {!events.length && (
                <tr><td colSpan="5" className="muted">No alarms triggered yet.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
