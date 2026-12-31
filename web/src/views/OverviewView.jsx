import React from 'react';
import { Sparkline } from '../components/Sparkline.jsx';
import { extractMetric } from '../lib/demo.js';
import {
  formatBytes,
  formatBytesPerSec,
  formatMetricValue,
  formatUptime,
  metricLabel,
} from '../lib/format.js';

function calcStats(values, isPct) {
  if (!values.length) return { min: 0, max: 0, avg: 0, p95: 0, trend: 'stable' };
  const sorted = [...values].sort((a, b) => a - b);
  const sum = values.reduce((a, b) => a + b, 0);
  const avg = sum / values.length;
  const p95 = sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * 0.95) - 1))];
  const delta = values[values.length - 1] - values[0];
  const band = Math.max(Math.abs(avg) * 0.02, isPct ? 0.5 : 1024);
  const trend = values.length < 2 || Math.abs(delta) <= band ? 'stable' : delta > 0 ? 'rising' : 'falling';
  return { min: sorted[0], max: sorted[sorted.length - 1], avg, p95, trend };
}

function trendBadge(trend) {
  if (trend === 'rising') return <span className="badge warn">↑ rising</span>;
  if (trend === 'falling') return <span className="badge ok">↓ falling</span>;
  return <span className="badge">→ stable</span>;
}

const CARD_METRICS = [
  { key: 'cpu_usage_pct', color: '#3b82f6', maxOverride: 100, minOverride: 0 },
  { key: 'memory_usage_pct', color: '#8b5cf6', maxOverride: 100, minOverride: 0 },
  { key: 'swap_usage_pct', color: '#a855f7', maxOverride: 100, minOverride: 0 },
  { key: 'disk_usage_pct', color: '#f59e0b', maxOverride: 100, minOverride: 0 },
  { key: 'disk_read_bytes_per_sec', color: '#06b6d4', maxOverride: null, minOverride: 0 },
  { key: 'disk_write_bytes_per_sec', color: '#0ea5e9', maxOverride: null, minOverride: 0 },
  { key: 'network_rx_bytes_per_sec', color: '#22c55e', maxOverride: null, minOverride: 0 },
  { key: 'network_tx_bytes_per_sec', color: '#10b981', maxOverride: null, minOverride: 0 },
  { key: 'battery_pct', color: '#84cc16', maxOverride: 100, minOverride: 0 },
  { key: 'gpu_vram_usage_pct', color: '#ec4899', maxOverride: 100, minOverride: 0 },
  { key: 'cpu_temp_c', color: '#ef4444', maxOverride: 100, minOverride: 25 },
  { key: 'gpu_temp_c', color: '#f97316', maxOverride: 100, minOverride: 25 },
];

export function OverviewView({
  snapshot,
  history,
  alarms,
  hostInfo,
  showProcesses,
  onToggleProcesses,
  onExport,
}) {
  const firingCount = alarms.filter((a) => a.state === 'firing').length;
  const pendingCount = alarms.filter((a) => a.state === 'pending').length;
  const alarmByMetric = Object.fromEntries(alarms.map((a) => [a.metric, a]));

  return (
    <div className="stack">
      <div className="host-strip">
        <span>Host<strong>{hostInfo?.hostname || 'Windows-PC'}</strong></span>
        <span>OS<strong>{hostInfo?.os_name || 'windows'} / {hostInfo?.arch || 'x86_64'}</strong></span>
        <span>Cores<strong>{snapshot?.cpu.logical_cores ?? hostInfo?.logical_cores ?? '—'}</strong></span>
        <span>Uptime<strong>{formatUptime(snapshot?.uptime_secs)}</strong></span>
        <span>Processes<strong>{snapshot?.system_totals?.process_count ?? '—'}</strong></span>
        <span>Threads<strong>{snapshot?.system_totals?.thread_count ?? '—'}</strong></span>
        <span>Handles<strong>{snapshot?.system_totals?.handle_count?.toLocaleString() ?? '—'}</strong></span>
        <span style={{ marginLeft: 'auto', display: 'flex', gap: 6 }}>
          <button className="btn sm" onClick={() => onExport('json')}>Export JSON</button>
          <button className="btn sm" onClick={() => onExport('csv')}>Export CSV</button>
        </span>
      </div>

      {(firingCount > 0 || pendingCount > 0) && (
        <div className="card" style={{ borderColor: firingCount > 0 ? 'var(--crit)' : 'var(--warn)' }}>
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <div className="row">
              <span className={`badge ${firingCount > 0 ? 'firing' : 'pending'}`}>
                {firingCount > 0 ? `${firingCount} Firing` : `${pendingCount} Pending`}
              </span>
              <span>
                {alarms
                  .filter((a) => a.state === 'firing' || a.state === 'pending')
                  .map((a) => `${metricLabel(a.metric)} (${formatMetricValue(a.metric, a.last_value)})`)
                  .join(' · ')}
              </span>
            </div>
          </div>
        </div>
      )}

      <div className="grid-metrics">
        {CARD_METRICS.map(({ key, color, minOverride, maxOverride }) => {
          const vals = history.map((s) => extractMetric(s, key)).filter((v) => v !== null && Number.isFinite(v));
          const latest = snapshot ? extractMetric(snapshot, key) : null;
          const stats = calcStats(vals, key.endsWith('_pct') || key.endsWith('_c'));
          const rule = alarmByMetric[key];
          const stateBadge =
            rule?.state === 'firing'
              ? <span className="badge firing">Firing</span>
              : rule?.state === 'pending'
                ? <span className="badge pending">Pending</span>
                : trendBadge(stats.trend);

          return (
            <div
              key={key}
              className="card"
              style={rule?.state === 'firing' ? { borderColor: 'rgba(239,68,68,0.55)' } : undefined}
            >
              <div className="card-header">
                <span className="card-title">{metricLabel(key)}</span>
                {stateBadge}
              </div>
              <div className="metric-value">{formatMetricValue(key, latest)}</div>
              <Sparkline
                values={vals}
                color={rule?.state === 'firing' ? 'var(--crit)' : color}
                minOverride={minOverride}
                maxOverride={maxOverride}
                threshold={rule?.enabled ? rule.threshold : null}
              />
              <div className="metric-stats">
                <span>min {formatMetricValue(key, vals.length ? stats.min : null)}</span>
                <span>avg {formatMetricValue(key, vals.length ? stats.avg : null)}</span>
                <span>p95 {formatMetricValue(key, vals.length ? stats.p95 : null)}</span>
              </div>
            </div>
          );
        })}
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <span className="card-title">Storage Drives</span>
            <span className="muted">{snapshot?.disks.length ?? 0} mounted</span>
          </div>
          <div className="stack">
            {(snapshot?.disks || []).map((d) => {
              const cls = d.usage_pct >= 90 ? 'crit' : d.usage_pct >= 75 ? 'warn' : '';
              return (
                <div key={d.mount}>
                  <div className="row" style={{ justifyContent: 'space-between', fontSize: 12 }}>
                    <strong>{d.mount}</strong>
                    <span className="muted">
                      {formatBytes(d.used_bytes)} / {formatBytes(d.total_bytes)} ({d.usage_pct.toFixed(1)}%)
                    </span>
                  </div>
                  <div className="progress-track">
                    <div className={`progress-fill ${cls}`} style={{ width: `${Math.min(100, d.usage_pct)}%` }} />
                  </div>
                </div>
              );
            })}
            {!snapshot?.disks?.length && <div className="muted">No fixed drives reported.</div>}
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title">Network Interfaces & GPU</span>
            <span className="muted">
              ↓ {formatBytesPerSec(snapshot?.network_total.rx_bytes_per_sec || 0)} · ↑{' '}
              {formatBytesPerSec(snapshot?.network_total.tx_bytes_per_sec || 0)}
            </span>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Interface</th><th>RX/s</th><th>TX/s</th><th>Link</th></tr>
              </thead>
              <tbody>
                {(snapshot?.network || []).map((n) => (
                  <tr key={n.name}>
                    <td>{n.name}</td>
                    <td>{formatBytesPerSec(n.rx_bytes_per_sec)}</td>
                    <td>{formatBytesPerSec(n.tx_bytes_per_sec)}</td>
                    <td>{(n.link_speed_bps / 1_000_000).toFixed(0)} Mbps</td>
                  </tr>
                ))}
                {!snapshot?.network?.length && (
                  <tr><td colSpan="4" className="muted">No active non-loopback interfaces.</td></tr>
                )}
              </tbody>
            </table>
          </div>
          {(snapshot?.gpus || []).map((g) => (
            <div key={g.name} style={{ marginTop: 10 }}>
              <div className="row" style={{ justifyContent: 'space-between', fontSize: 12 }}>
                <strong>{g.name}</strong>
                <span className="muted">
                  {g.vram_used_bytes != null
                    ? `${formatBytes(g.vram_used_bytes)} / ${formatBytes(g.vram_total_bytes)}`
                    : formatBytes(g.vram_total_bytes)}
                </span>
              </div>
              {g.vram_usage_pct != null && (
                <div className="progress-track">
                  <div className="progress-fill" style={{ width: `${Math.min(100, g.vram_usage_pct)}%` }} />
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <span className="card-title">Top Processes (On-Demand)</span>
          <div className="row">
            <span className="muted">Collect processes</span>
            <button
              className={`toggle ${showProcesses ? 'on' : ''}`}
              onClick={onToggleProcesses}
              aria-label="Toggle process sampling"
            />
          </div>
        </div>
        {showProcesses ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>PID</th><th>Process</th><th>Working Set Memory</th></tr>
              </thead>
              <tbody>
                {(snapshot?.top_processes || []).map((p) => (
                  <tr key={p.pid}>
                    <td className="muted">{p.pid}</td>
                    <td>{p.name}</td>
                    <td>{formatBytes(p.memory_bytes)}</td>
                  </tr>
                ))}
                {!snapshot?.top_processes?.length && (
                  <tr><td colSpan="3" className="muted">Waiting for process snapshot...</td></tr>
                )}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="muted">Disabled by default to keep background sampling overhead minimal.</div>
        )}
      </div>
    </div>
  );
}
