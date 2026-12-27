import React from 'react';

/**
 * Tiny zero-dependency inline SVG sparkline with optional alarm threshold line.
 */
export function Sparkline({
  values = [],
  color = 'var(--accent)',
  height = 40,
  minOverride = null,
  maxOverride = null,
  threshold = null,
}) {
  const width = 220;
  if (!values.length) {
    return <svg viewBox={`0 0 ${width} ${height}`} style={{ width: '100%', height }} />;
  }

  const rawMin = minOverride !== null ? minOverride : Math.min(...values);
  const rawMax = maxOverride !== null ? maxOverride : Math.max(...values);
  const span = rawMax - rawMin || 1;
  const pad = 3;

  const points = values.map((v, i) => {
    const x = values.length === 1 ? width : (i / (values.length - 1)) * width;
    const norm = Math.max(0, Math.min(1, (v - rawMin) / span));
    const y = height - pad - norm * (height - pad * 2);
    return [x, y];
  });

  const linePath = points
    .map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`)
    .join(' ');
  const areaPath = `${linePath} L${width},${height} L0,${height} Z`;

  let thresholdY = null;
  if (threshold !== null && Number.isFinite(threshold)) {
    const tn = (threshold - rawMin) / span;
    if (tn >= 0 && tn <= 1) {
      thresholdY = height - pad - tn * (height - pad * 2);
    }
  }

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      preserveAspectRatio="none"
      style={{ width: '100%', height, display: 'block' }}
    >
      <path d={areaPath} fill={color} fillOpacity="0.14" />
      {thresholdY !== null && (
        <line
          x1="0"
          y1={thresholdY.toFixed(1)}
          x2={width}
          y2={thresholdY.toFixed(1)}
          stroke="var(--crit)"
          strokeWidth="1"
          strokeDasharray="3 3"
          opacity="0.7"
        />
      )}
      <path d={linePath} fill="none" stroke={color} strokeWidth="1.8" strokeLinejoin="round" />
    </svg>
  );
}
