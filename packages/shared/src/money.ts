export const MICRODOLLARS_PER_USD = 1_000_000n;
export const MAX_MICRODOLLARS = 1_000_000_000_000_000n; // 10^15 ($1B), well below 2^53 - 1
export const MIN_MICRODOLLARS = 0n;

export type Microdollars = bigint;
export type RoundingMode = 'half_up' | 'floor' | 'ceil' | 'trunc';

export type MoneyErrorCode =
  'UNSAFE_NUMBER' | 'INVALID_FORMAT' | 'OUT_OF_BOUNDS' | 'DIVISION_BY_ZERO';

export class MoneyError extends Error {
  readonly code: MoneyErrorCode;

  constructor(code: MoneyErrorCode, message: string) {
    super(message);
    this.name = 'MoneyError';
    this.code = code;
  }
}

export interface BoundsOptions {
  allowNegative?: boolean;
}

function rejectUnsafeNumber(value: unknown): void {
  if (typeof value === 'number') {
    throw new MoneyError(
      'UNSAFE_NUMBER',
      'JavaScript number is not allowed for monetary values; use bigint or decimal string.',
    );
  }
}

export function assertMicrodollarBounds(value: bigint, options: BoundsOptions = {}): Microdollars {
  rejectUnsafeNumber(value);
  if (typeof value !== 'bigint') {
    throw new MoneyError('INVALID_FORMAT', 'Expected bigint microdollar value.');
  }
  const min = options.allowNegative ? -MAX_MICRODOLLARS : MIN_MICRODOLLARS;
  if (value < min || value > MAX_MICRODOLLARS) {
    throw new MoneyError(
      'OUT_OF_BOUNDS',
      `Microdollar value ${value.toString()} is outside [${min.toString()}, ${MAX_MICRODOLLARS.toString()}].`,
    );
  }
  return value;
}

export function parseMicrodollars(value: string, options: BoundsOptions = {}): Microdollars {
  rejectUnsafeNumber(value);
  if (typeof value !== 'string' || !/^-?\d+$/.test(value)) {
    throw new MoneyError('INVALID_FORMAT', `Invalid microdollar decimal string: ${String(value)}`);
  }
  return assertMicrodollarBounds(BigInt(value), options);
}

export function serializeMicrodollars(value: Microdollars, options: BoundsOptions = {}): string {
  return assertMicrodollarBounds(value, options).toString(10);
}

export function formatUsd(value: Microdollars, options: BoundsOptions = {}): string {
  const checked = assertMicrodollarBounds(value, options);
  const negative = checked < 0n;
  const abs = negative ? -checked : checked;
  const whole = abs / MICRODOLLARS_PER_USD;
  const frac = (abs % MICRODOLLARS_PER_USD).toString(10).padStart(6, '0');
  return `${negative ? '-' : ''}${whole.toString(10)}.${frac}`;
}

export function divideBigIntRounded(
  numerator: bigint,
  denominator: bigint,
  rounding: RoundingMode = 'half_up',
): bigint {
  rejectUnsafeNumber(numerator);
  rejectUnsafeNumber(denominator);
  if (denominator === 0n) {
    throw new MoneyError('DIVISION_BY_ZERO', 'Cannot divide by zero.');
  }

  const normalizedNum = denominator < 0n ? -numerator : numerator;
  const normalizedDen = denominator < 0n ? -denominator : denominator;
  const quotient = normalizedNum / normalizedDen;
  const remainder = normalizedNum % normalizedDen;

  if (remainder === 0n || rounding === 'trunc') {
    return quotient;
  }

  const isNegative = normalizedNum < 0n;
  if (rounding === 'floor') {
    return isNegative ? quotient - 1n : quotient;
  }
  if (rounding === 'ceil') {
    return isNegative ? quotient : quotient + 1n;
  }

  // half_up: ties round away from zero
  const absRemainder = remainder < 0n ? -remainder : remainder;
  const twiceRemainder = absRemainder * 2n;
  if (twiceRemainder >= normalizedDen) {
    return isNegative ? quotient - 1n : quotient + 1n;
  }
  return quotient;
}

export function parseUsdToMicrodollars(
  usd: string,
  rounding: RoundingMode = 'half_up',
  options: BoundsOptions = {},
): Microdollars {
  rejectUnsafeNumber(usd);
  if (typeof usd !== 'string' || !/^-?\d+(?:\.\d+)?$/.test(usd)) {
    throw new MoneyError('INVALID_FORMAT', `Invalid USD decimal string: ${String(usd)}`);
  }

  const negative = usd.startsWith('-');
  const unsigned = negative ? usd.slice(1) : usd;
  const [wholePart = '0', fracPart = ''] = unsigned.split('.');

  const base = BigInt(wholePart) * MICRODOLLARS_PER_USD;
  let microFrac = 0n;

  if (fracPart.length <= 6) {
    microFrac = BigInt(fracPart.padEnd(6, '0'));
  } else {
    const scale = 10n ** BigInt(fracPart.length - 6);
    const signedFrac = negative ? -BigInt(fracPart) : BigInt(fracPart);
    const rounded = divideBigIntRounded(signedFrac, scale, rounding);
    const result = (negative ? -base : base) + rounded;
    return assertMicrodollarBounds(result, options);
  }

  const result = negative ? -(base + microFrac) : base + microFrac;
  return assertMicrodollarBounds(result, options);
}

export function addMicrodollars(
  a: Microdollars,
  b: Microdollars,
  options: BoundsOptions = {},
): Microdollars {
  assertMicrodollarBounds(a, options);
  assertMicrodollarBounds(b, options);
  return assertMicrodollarBounds(a + b, options);
}

export function subtractMicrodollars(
  a: Microdollars,
  b: Microdollars,
  options: BoundsOptions = {},
): Microdollars {
  assertMicrodollarBounds(a, options);
  assertMicrodollarBounds(b, options);
  return assertMicrodollarBounds(a - b, options);
}

export function multiplyMicrodollars(
  amount: Microdollars,
  factor: bigint,
  options: BoundsOptions = {},
): Microdollars {
  assertMicrodollarBounds(amount, options);
  rejectUnsafeNumber(factor);
  if (typeof factor !== 'bigint') {
    throw new MoneyError('INVALID_FORMAT', 'Expected bigint factor.');
  }
  return assertMicrodollarBounds(amount * factor, options);
}

export function divideMicrodollars(
  numerator: Microdollars,
  denominator: bigint,
  rounding: RoundingMode = 'half_up',
  options: BoundsOptions = {},
): Microdollars {
  assertMicrodollarBounds(numerator, options);
  rejectUnsafeNumber(denominator);
  if (typeof denominator !== 'bigint') {
    throw new MoneyError('INVALID_FORMAT', 'Expected bigint denominator.');
  }
  return assertMicrodollarBounds(divideBigIntRounded(numerator, denominator, rounding), options);
}

export function calculateTokenCostMicrodollars(
  tokens: bigint,
  ratePerMillionMicrodollars: Microdollars,
  rounding: RoundingMode = 'ceil',
): Microdollars {
  rejectUnsafeNumber(tokens);
  if (typeof tokens !== 'bigint' || tokens < 0n) {
    throw new MoneyError('INVALID_FORMAT', 'Token count must be a non-negative bigint.');
  }
  assertMicrodollarBounds(ratePerMillionMicrodollars);
  const raw = tokens * ratePerMillionMicrodollars;
  return assertMicrodollarBounds(divideBigIntRounded(raw, MICRODOLLARS_PER_USD, rounding));
}
