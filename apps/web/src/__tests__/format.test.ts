import { describe, expect, it } from 'vitest';
import {
  formatBucketLabel,
  formatLatencyMs,
  formatMicrodollars,
  formatNumber,
  formatPercent,
} from '../lib/format';

describe('format utilities', () => {
  it('formats microdollars using BigInt arithmetic', () => {
    expect(formatMicrodollars('0')).toBe('$0.00');
    expect(formatMicrodollars('1000000')).toBe('$1.00');
    expect(formatMicrodollars('123450000')).toBe('$123.45');
    expect(formatMicrodollars('2500')).toBe('$0.0025');
    expect(formatMicrodollars('-5000000')).toBe('-$5.00');
    expect(formatMicrodollars('invalid')).toBe('$0.00');
  });

  it('formats numbers, percentages, and latencies', () => {
    expect(formatNumber(12345)).toBe('12,345');
    expect(formatPercent(null)).toBe('—');
    expect(formatPercent(0.985)).toBe('98.5%');
    expect(formatLatencyMs(null)).toBe('—');
    expect(formatLatencyMs(245.6)).toBe('246ms');
    expect(formatLatencyMs(1450)).toBe('1.45s');
  });

  it('formats time bucket labels for hour and day', () => {
    expect(formatBucketLabel('2026-12-01T14:00:00.000Z', 'day')).toContain('Dec');
    expect(formatBucketLabel('2026-12-01T14:00:00.000Z', 'hour')).toBe('14:00');
  });
});
