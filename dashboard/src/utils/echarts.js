export const COLORS = [
  '#00d4ff',
  '#10b981',
  '#a855f7',
  '#f97316',
  '#6366f1',
  '#f59e0b',
  '#ef4444',
  '#38bdf8',
];

export const PALETTE = {
  cyan: '#00d4ff',
  indigo: '#6366f1',
  green: '#10b981',
  amber: '#f59e0b',
  orange: '#f97316',
  red: '#ef4444',
  purple: '#a855f7',
  blue: '#38bdf8',
  slate: '#64748b',
};

export const TIER_COLORS = {
  Low: '#10b981',
  Medium: '#f59e0b',
  High: '#f97316',
  Critical: '#ef4444',
};

export const baseTooltip = {
  backgroundColor: 'rgba(10, 16, 31, 0.96)',
  borderColor: 'rgba(56, 189, 248, 0.28)',
  borderWidth: 1,
  padding: [10, 14],
  textStyle: {
    color: '#f1f5f9',
    fontSize: 12,
    fontFamily: "'IBM Plex Sans', 'Inter', sans-serif",
  },
};

export const axisStyle = {
  axisLine: { lineStyle: { color: 'rgba(148, 163, 184, 0.14)' } },
  axisTick: { show: false },
  axisLabel: { color: '#94a3b8', fontSize: 11, fontFamily: "'IBM Plex Sans', sans-serif" },
  splitLine: { lineStyle: { color: 'rgba(148, 163, 184, 0.07)', type: 'dashed' } },
};

export function base(extra = {}) {
  return {
    backgroundColor: 'transparent',
    textStyle: { fontFamily: "'IBM Plex Sans', 'Inter', sans-serif", color: '#94a3b8' },
    tooltip: { ...baseTooltip },
    grid: { top: 36, right: 20, bottom: 36, left: 48, containLabel: true },
    ...extra,
  };
}
