// Relative time ranges ("range=2d" in the address): the page turns one into a start time each time it loads, so
// a refresh keeps showing the last N minutes / hours / days.
export const RANGES = [
  { key: '5m', n: 5, unit: 'm' }, { key: '15m', n: 15, unit: 'm' }, { key: '30m', n: 30, unit: 'm' },
  { key: '1h', n: 1, unit: 'h' }, { key: '2h', n: 2, unit: 'h' }, { key: '8h', n: 8, unit: 'h' },
  { key: '1d', n: 1, unit: 'd' }, { key: '2d', n: 2, unit: 'd' }, { key: '7d', n: 7, unit: 'd' },
  { key: '14d', n: 14, unit: 'd' }, { key: '30d', n: 30, unit: 'd' },
]
const UNIT_MS = { m: 60e3, h: 3600e3, d: 86400e3 }

// milliseconds of a range key, or 0 when it is not one of ours
export function rangeMs(key) {
  const r = RANGES.find((x) => x.key === key)
  return r ? r.n * UNIT_MS[r.unit] : 0
}
