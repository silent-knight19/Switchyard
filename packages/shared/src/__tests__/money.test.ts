import { describe, expect, it } from 'vitest';
import fc from 'fast-check';
import {
  MAX_MICRODOLLARS,
  MICRODOLLARS_PER_USD,
  MoneyError,
  addMicrodollars,
  assertMicrodollarBounds,
  calculateTokenCostMicrodollars,
  divideBigIntRounded,
  divideMicrodollars,
  formatUsd,
  multiplyMicrodollars,
  parseMicrodollars,
  parseUsdToMicrodollars,
  serializeMicrodollars,
  subtractMicrodollars,
} from '../money.js';

describe('SW-2.1.1 monetary arithmetic', () => {
  it('enforces 1 USD = 1,000,000 microdollars', () => {
    expect(MICRODOLLARS_PER_USD).toBe(1_000_000n);
    expect(parseUsdToMicrodollars('1')).toBe(1_000_000n);
    expect(parseUsdToMicrodollars('1.234567')).toBe(1_234_567n);
    expect(formatUsd(1_234_567n)).toBe('1.234567');
  });

  it('rejects unsafe JavaScript numbers at runtime', () => {
    expect(() => assertMicrodollarBounds(100 as unknown as bigint)).toThrow(MoneyError);
    expect(() => parseMicrodollars(100 as unknown as string)).toThrow(MoneyError);
    expect(() => parseUsdToMicrodollars(1.5 as unknown as string)).toThrow(MoneyError);
    expect(() => multiplyMicrodollars(10n, 2 as unknown as bigint)).toThrow(MoneyError);
    expect(() => divideMicrodollars(10n, 2 as unknown as bigint)).toThrow(MoneyError);
  });

  it('enforces 10^15 microdollar bounds', () => {
    expect(assertMicrodollarBounds(MAX_MICRODOLLARS)).toBe(MAX_MICRODOLLARS);
    expect(() => assertMicrodollarBounds(MAX_MICRODOLLARS + 1n)).toThrow(MoneyError);
    expect(() => assertMicrodollarBounds(-1n)).toThrow(MoneyError);
    expect(assertMicrodollarBounds(-MAX_MICRODOLLARS, { allowNegative: true })).toBe(
      -MAX_MICRODOLLARS,
    );
    expect(() => assertMicrodollarBounds(-MAX_MICRODOLLARS - 1n, { allowNegative: true })).toThrow(
      MoneyError,
    );
  });

  it('detects overflow beyond 10^15 on arithmetic operations', () => {
    expect(() => addMicrodollars(MAX_MICRODOLLARS, 1n)).toThrow(MoneyError);
    expect(() => subtractMicrodollars(0n, 1n)).toThrow(MoneyError);
    expect(() => multiplyMicrodollars(MAX_MICRODOLLARS, 2n)).toThrow(MoneyError);
  });

  it('supports explicit rounding modes without precision loss', () => {
    expect(divideBigIntRounded(5n, 2n, 'half_up')).toBe(3n);
    expect(divideBigIntRounded(5n, 2n, 'floor')).toBe(2n);
    expect(divideBigIntRounded(5n, 2n, 'ceil')).toBe(3n);
    expect(divideBigIntRounded(5n, 2n, 'trunc')).toBe(2n);

    expect(parseUsdToMicrodollars('0.0000015', 'half_up')).toBe(2n);
    expect(parseUsdToMicrodollars('0.0000015', 'floor')).toBe(1n);
    expect(parseUsdToMicrodollars('0.0000011', 'ceil')).toBe(2n);
    expect(parseUsdToMicrodollars('0.0000019', 'trunc')).toBe(1n);
  });

  it('calculates token costs deterministically', () => {
    expect(calculateTokenCostMicrodollars(1_000_000n, 100_000n)).toBe(100_000n);
    expect(calculateTokenCostMicrodollars(1n, 100_000n, 'ceil')).toBe(1n);
    expect(calculateTokenCostMicrodollars(1n, 100_000n, 'floor')).toBe(0n);
  });

  it('round-trips JSON decimal-string serialization (property-based)', () => {
    fc.assert(
      fc.property(fc.bigInt({ min: 0n, max: MAX_MICRODOLLARS }), (amount) => {
        const serialized = serializeMicrodollars(amount);
        const parsed = parseMicrodollars(serialized);
        expect(parsed).toBe(amount);
      }),
    );
  });

  it('preserves add/subtract inverse within bounds (property-based)', () => {
    fc.assert(
      fc.property(
        fc.bigInt({ min: 0n, max: MAX_MICRODOLLARS / 2n }),
        fc.bigInt({ min: 0n, max: MAX_MICRODOLLARS / 2n }),
        (a, b) => {
          const sum = addMicrodollars(a, b);
          expect(subtractMicrodollars(sum, b)).toBe(a);
          expect(subtractMicrodollars(sum, a)).toBe(b);
        },
      ),
    );
  });
});
