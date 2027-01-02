const GIB = 1024 ** 3;
const MIB = 1024 ** 2;

export function createInitialAlarms() {
  return [
    { id: 'default_cpu_usage_pct', metric: 'cpu_usage_pct', operator: 'above', threshold: 90, hysteresis: 5, sustain_samples: 3, cooldown_secs: 60, severity: 'warning', enabled: true, label: 'High CPU usage', state: 'ok', breach_streak: 0, last_value: 28.4, last_fired_unix_ms: 0 },
    { id: 'default_memory_usage_pct', metric: 'memory_usage_pct', operator: 'above', threshold: 85, hysteresis: 5, sustain_samples: 3, cooldown_secs: 60, severity: 'warning', enabled: true, label: 'High RAM usage', state: 'ok', breach_streak: 0, last_value: 64.2, last_fired_unix_ms: 0 },
    { id: 'default_swap_usage_pct', metric: 'swap_usage_pct', operator: 'above', threshold: 75, hysteresis: 5, sustain_samples: 3, cooldown_secs: 120, severity: 'warning', enabled: true, label: 'High swap/pagefile usage', state: 'ok', breach_streak: 0, last_value: 19.5, last_fired_unix_ms: 0 },
    { id: 'default_disk_usage_pct', metric: 'disk_usage_pct', operator: 'above', threshold: 90, hysteresis: 2, sustain_samples: 2, cooldown_secs: 300, severity: 'critical', enabled: true, label: 'Low disk space', state: 'ok', breach_streak: 0, last_value: 71.0, last_fired_unix_ms: 0 },
    { id: 'default_disk_read_bytes_per_sec', metric: 'disk_read_bytes_per_sec', operator: 'above', threshold: 500 * MIB, hysteresis: 50 * MIB, sustain_samples: 3, cooldown_secs: 60, severity: 'info', enabled: true, label: 'Heavy disk read throughput', state: 'ok', breach_streak: 0, last_value: 18 * MIB, last_fired_unix_ms: 0 },
    { id: 'default_disk_write_bytes_per_sec', metric: 'disk_write_bytes_per_sec', operator: 'above', threshold: 500 * MIB, hysteresis: 50 * MIB, sustain_samples: 3, cooldown_secs: 60, severity: 'info', enabled: true, label: 'Heavy disk write throughput', state: 'ok', breach_streak: 0, last_value: 9 * MIB, last_fired_unix_ms: 0 },
    { id: 'default_network_rx_bytes_per_sec', metric: 'network_rx_bytes_per_sec', operator: 'above', threshold: 100 * MIB, hysteresis: 10 * MIB, sustain_samples: 3, cooldown_secs: 60, severity: 'info', enabled: true, label: 'High download throughput', state: 'ok', breach_streak: 0, last_value: 4.2 * MIB, last_fired_unix_ms: 0 },
    { id: 'default_network_tx_bytes_per_sec', metric: 'network_tx_bytes_per_sec', operator: 'above', threshold: 100 * MIB, hysteresis: 10 * MIB, sustain_samples: 3, cooldown_secs: 60, severity: 'info', enabled: true, label: 'High upload throughput', state: 'ok', breach_streak: 0, last_value: 1.1 * MIB, last_fired_unix_ms: 0 },
    { id: 'default_battery_pct', metric: 'battery_pct', operator: 'below', threshold: 20, hysteresis: 3, sustain_samples: 2, cooldown_secs: 180, severity: 'warning', enabled: true, label: 'Low battery', state: 'ok', breach_streak: 0, last_value: 78, last_fired_unix_ms: 0 },
    { id: 'default_gpu_vram_usage_pct', metric: 'gpu_vram_usage_pct', operator: 'above', threshold: 90, hysteresis: 5, sustain_samples: 3, cooldown_secs: 60, severity: 'warning', enabled: true, label: 'High GPU VRAM usage', state: 'ok', breach_streak: 0, last_value: 44.5, last_fired_unix_ms: 0 },
    { id: 'default_cpu_temp_c', metric: 'cpu_temp_c', operator: 'above', threshold: 85, hysteresis: 5, sustain_samples: 3, cooldown_secs: 60, severity: 'critical', enabled: true, label: 'High CPU temperature', state: 'ok', breach_streak: 0, last_value: 58.0, last_fired_unix_ms: 0 },
    { id: 'default_gpu_temp_c', metric: 'gpu_temp_c', operator: 'above', threshold: 85, hysteresis: 5, sustain_samples: 3, cooldown_secs: 60, severity: 'critical', enabled: true, label: 'High GPU temperature', state: 'ok', breach_streak: 0, last_value: 52.0, last_fired_unix_ms: 0 },
  ];
}

function clamp(v, lo, hi) {
  return Math.max(lo, Math.min(hi, v));
}

export function nextDemoSnapshot(prev, tick) {
  const wave = Math.sin(tick * 0.45);
  const cpuTotal = clamp((prev?.cpu.total_usage_pct ?? 28) + wave * 6 + (Math.random() - 0.48) * 5, 6, 98);
  const userPct = cpuTotal * 0.72;
  const kernelPct = cpuTotal * 0.28;
  const memPct = clamp((prev?.memory.usage_pct ?? 64) + Math.cos(tick * 0.2) * 1.4 + (Math.random() - 0.5) * 1.2, 35, 96);
  const memTotal = 32 * GIB;
  const memUsed = Math.round((memTotal * memPct) / 100);
  const swapPct = clamp((prev?.memory.swap_usage_pct ?? 18) + (Math.random() - 0.5) * 0.8, 5, 85);
  const swapTotal = 8 * GIB;
  const swapUsed = Math.round((swapTotal * swapPct) / 100);
  const readBps = Math.max(0.2 * MIB, (12 + Math.abs(Math.sin(tick * 0.7)) * 45 + Math.random() * 14) * MIB);
  const writeBps = Math.max(0.1 * MIB, (6 + Math.abs(Math.cos(tick * 0.5)) * 22 + Math.random() * 8) * MIB);
  const rxBps = Math.max(0.05 * MIB, (3.2 + Math.abs(Math.sin(tick * 0.35)) * 18 + Math.random() * 4) * MIB);
  const txBps = Math.max(0.02 * MIB, (0.9 + Math.abs(Math.cos(tick * 0.4)) * 6 + Math.random() * 2) * MIB);
  const vramPct = clamp((prev?.gpus[0]?.vram_usage_pct ?? 44) + (Math.random() - 0.5) * 3.5, 18, 95);
  const vramTotal = 16 * GIB;
  const vramUsed = Math.round((vramTotal * vramPct) / 100);
  const batPct = clamp(Math.round((prev?.battery?.percent ?? 78) - (tick % 12 === 0 ? 1 : 0)), 14, 100);
  const cpuTemp = clamp(46 + cpuTotal * 0.42 + (Math.random() - 0.5) * 2, 36, 94);
  const gpuTemp = clamp(40 + vramPct * 0.38 + (Math.random() - 0.5) * 1.5, 34, 88);

  return {
    timestamp_unix_ms: Date.now(),
    uptime_secs: (prev?.uptime_secs ?? 18240) + 2,
    cpu: {
      total_usage_pct: Number(cpuTotal.toFixed(2)),
      user_pct: Number(userPct.toFixed(2)),
      kernel_pct: Number(kernelPct.toFixed(2)),
      idle_pct: Number(Math.max(0, 100 - cpuTotal).toFixed(2)),
      logical_cores: 16,
    },
    memory: {
      total_bytes: memTotal,
      used_bytes: memUsed,
      available_bytes: memTotal - memUsed,
      usage_pct: Number(memPct.toFixed(2)),
      swap_total_bytes: swapTotal,
      swap_used_bytes: swapUsed,
      swap_usage_pct: Number(swapPct.toFixed(2)),
    },
    disks: [
      { mount: 'C:\\', total_bytes: 1000 * GIB, used_bytes: 710 * GIB, free_bytes: 290 * GIB, usage_pct: 71.0 },
      { mount: 'D:\\', total_bytes: 2000 * GIB, used_bytes: 980 * GIB, free_bytes: 1020 * GIB, usage_pct: 49.0 },
    ],
    disk_io: {
      read_bytes_total: (prev?.disk_io.read_bytes_total ?? 120 * GIB) + Math.round(readBps * 2),
      write_bytes_total: (prev?.disk_io.write_bytes_total ?? 84 * GIB) + Math.round(writeBps * 2),
      read_bytes_per_sec: Number(readBps.toFixed(0)),
      write_bytes_per_sec: Number(writeBps.toFixed(0)),
    },
    network: [
      {
        name: 'Wi-Fi 6E',
        rx_bytes_total: (prev?.network[0]?.rx_bytes_total ?? 48 * GIB) + Math.round(rxBps * 2),
        tx_bytes_total: (prev?.network[0]?.tx_bytes_total ?? 12 * GIB) + Math.round(txBps * 2),
        rx_bytes_per_sec: Number(rxBps.toFixed(0)),
        tx_bytes_per_sec: Number(txBps.toFixed(0)),
        link_speed_bps: 1201_000_000,
        is_up: true,
      },
      {
        name: 'Ethernet 2.5G',
        rx_bytes_total: 2 * GIB,
        tx_bytes_total: 420 * MIB,
        rx_bytes_per_sec: 0,
        tx_bytes_per_sec: 0,
        link_speed_bps: 2500_000_000,
        is_up: true,
      },
    ],
    network_total: {
      rx_bytes_total: (prev?.network_total.rx_bytes_total ?? 50 * GIB) + Math.round(rxBps * 2),
      tx_bytes_total: (prev?.network_total.tx_bytes_total ?? 12.4 * GIB) + Math.round(txBps * 2),
      rx_bytes_per_sec: Number(rxBps.toFixed(0)),
      tx_bytes_per_sec: Number(txBps.toFixed(0)),
    },
    battery: {
      percent: batPct,
      ac_connected: false,
      charging: false,
      seconds_remaining: batPct * 145,
    },
    gpus: [
      {
        name: 'NVIDIA GeForce RTX 4080',
        vendor: 'NVIDIA',
        vram_total_bytes: vramTotal,
        vram_used_bytes: vramUsed,
        vram_usage_pct: Number(vramPct.toFixed(2)),
        shared_memory_bytes: 16 * GIB,
        is_discrete: true,
      },
    ],
    sensors: {
      cpu_temp_c: Number(cpuTemp.toFixed(1)),
      gpu_temp_c: Number(gpuTemp.toFixed(1)),
    },
    system_totals: {
      process_count: 194 + (tick % 5),
      thread_count: 2640 + (tick % 17),
      handle_count: 78420 + (tick % 90),
    },
    top_processes: [
      { pid: 4120, name: 'kestrel.exe', memory_bytes: 14 * MIB },
      { pid: 11284, name: 'Code.exe', memory_bytes: 1.4 * GIB },
      { pid: 8920, name: 'chrome.exe', memory_bytes: 2.1 * GIB },
      { pid: 2208, name: 'dwm.exe', memory_bytes: 340 * MIB },
      { pid: 5044, name: 'MsMpEng.exe', memory_bytes: 490 * MIB },
      { pid: 6321, name: 'explorer.exe', memory_bytes: 215 * MIB },
    ].sort((a, b) => b.memory_bytes - a.memory_bytes),
  };
}

export function extractMetric(snap, metric) {
  if (!snap) return null;
  switch (metric) {
    case 'cpu_usage_pct': return snap.cpu.total_usage_pct;
    case 'memory_usage_pct': return snap.memory.usage_pct;
    case 'swap_usage_pct': return snap.memory.swap_usage_pct;
    case 'disk_usage_pct': return snap.disks.length ? Math.max(...snap.disks.map((d) => d.usage_pct)) : null;
    case 'disk_read_bytes_per_sec': return snap.disk_io.read_bytes_per_sec;
    case 'disk_write_bytes_per_sec': return snap.disk_io.write_bytes_per_sec;
    case 'network_rx_bytes_per_sec': return snap.network_total.rx_bytes_per_sec;
    case 'network_tx_bytes_per_sec': return snap.network_total.tx_bytes_per_sec;
    case 'battery_pct': return snap.battery ? snap.battery.percent : null;
    case 'gpu_vram_usage_pct': return snap.gpus.length ? Math.max(...snap.gpus.map((g) => g.vram_usage_pct ?? 0)) : null;
    case 'cpu_temp_c': return snap.sensors.cpu_temp_c;
    case 'gpu_temp_c': return snap.sensors.gpu_temp_c;
    default: return null;
  }
}

export function demoSessions() {
  return [
    { thread_id: 'sess-a1b2c3d4', title: 'No sound from speakers', problem_summary: 'Audiosrv stopped and disabled', status: 'completed', engine_used: 'cloud', provider_or_model: 'gemini-2.5-flash', updated_at: '2026-12-27 14:40:12' },
    { thread_id: 'sess-e5f6g7h8', title: 'Wi-Fi keeps disconnecting', problem_summary: 'DNS/adapter timeout after sleep', status: 'paused', engine_used: 'builtin_offline', provider_or_model: 'Qwen3.5-4B-GGUF', updated_at: '2026-12-27 15:10:03' },
  ];
}

export function demoHistorySeed() {
  const arr = [];
  let prev = null;
  for (let i = 0; i < 24; i += 1) {
    prev = nextDemoSnapshot(prev, i);
    prev.timestamp_unix_ms = Date.now() - (24 - i) * 2000;
    arr.push(prev);
  }
  return arr;
}
