const MICRODOLLARS_PER_DOLLAR = 1_000_000n;

/**
 * Formats integer microdollars (as string) into a USD currency string using BigInt arithmetic.
 */
export function formatMicrodollars(raw: string | bigint): string {
  let microdollars: bigint;
  try {
    microdollars = typeof raw === 'bigint' ? raw : BigInt(raw);
  } catch {
    return '$0.00';
  }

  const isNegative = microdollars < 0n;
  const abs = isNegative ? -microdollars : microdollars;
  const whole = abs / MICRODOLLARS_PER_DOLLAR;
  const remainder = abs % MICRODOLLARS_PER_DOLLAR;

  // Show 2 decimal places for >= $0.01 or $0.00, and up to 4 decimal places for sub-cent non-zero amounts
  const cents = remainder / 10_000n;
  const subCents = remainder % 10_000n;

  let fraction: string;
  if (whole === 0n && cents === 0n && subCents > 0n) {
    fraction = remainder.toString().padStart(6, '0').slice(0, 4);
  } else {
    fraction = cents.toString().padStart(2, '0');
  }

  const formattedWhole = whole.toLocaleString('en-US');
  return `${isNegative ? '-' : ''}$${formattedWhole}.${fraction}`;
}

export function formatNumber(value: number): string {
  return value.toLocaleString('en-US');
}

export function formatPercent(rate: number | null): string {
  if (rate === null || !Number.isFinite(rate)) {
    return '—';
  }
  return `${(rate * 100).toFixed(1)}%`;
}

export function formatLatencyMs(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) {
    return '—';
  }
  if (ms >= 1000) {
    return `${(ms / 1000).toFixed(2)}s`;
  }
  return `${Math.round(ms)}ms`;
}

export function formatBucketLabel(iso: string, bucket: 'hour' | 'day'): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  if (bucket === 'day') {
    return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
  }
  return date.toLocaleTimeString('en-US', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'UTC',
  });
}
