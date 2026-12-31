export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / 1024 ** i;
  return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

export function formatBytesPerSec(bps) {
  return `${formatBytes(bps)}/s`;
}

export function formatUptime(secs) {
  if (!secs || secs < 0) return '0m 0s';
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${Math.floor(secs % 60)}s`;
}

export function formatTime(tsMs) {
  if (!tsMs) return '—';
  return new Date(tsMs).toLocaleTimeString([], { hour12: false });
}

export function downloadTextFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function metricLabel(metric) {
  const labels = {
    cpu_usage_pct: 'CPU Usage',
    memory_usage_pct: 'Memory Usage',
    swap_usage_pct: 'Swap / Pagefile',
    disk_usage_pct: 'Disk Usage (Max)',
    disk_read_bytes_per_sec: 'Disk Read',
    disk_write_bytes_per_sec: 'Disk Write',
    network_rx_bytes_per_sec: 'Network Down',
    network_tx_bytes_per_sec: 'Network Up',
    battery_pct: 'Battery',
    gpu_vram_usage_pct: 'GPU VRAM',
    cpu_temp_c: 'CPU Temp',
    gpu_temp_c: 'GPU Temp',
  };
  return labels[metric] || metric;
}

export function metricUnit(metric) {
  if (metric.endsWith('_pct')) return '%';
  if (metric.endsWith('_per_sec')) return 'B/s';
  if (metric.endsWith('_c')) return '°C';
  return '';
}

export function formatMetricValue(metric, value) {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  if (metric.endsWith('_per_sec')) return formatBytesPerSec(value);
  if (metric.endsWith('_pct')) return `${value.toFixed(1)}%`;
  if (metric.endsWith('_c')) return `${value.toFixed(1)}°C`;
  return value.toFixed(2);
}

export const ALL_METRICS = [
  'cpu_usage_pct',
  'memory_usage_pct',
  'swap_usage_pct',
  'disk_usage_pct',
  'disk_read_bytes_per_sec',
  'disk_write_bytes_per_sec',
  'network_rx_bytes_per_sec',
  'network_tx_bytes_per_sec',
  'battery_pct',
  'gpu_vram_usage_pct',
  'cpu_temp_c',
  'gpu_temp_c',
];
