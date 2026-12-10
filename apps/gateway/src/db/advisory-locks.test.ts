import { describe, expect, it } from 'vitest';
import {
  GATEWAY_ADVISORY_LOCKS,
  GATEWAY_EPOCH_XACT_LOCK_KEY,
  GATEWAY_SINGLETON_SESSION_LOCK_KEY,
  toPgBigintParam,
} from './advisory-locks.js';

describe('advisory-locks registry (SW-2.2.1)', () => {
  it('defines distinct, non-colliding lock keys for singleton session and epoch xact locks', () => {
    const values = Object.values(GATEWAY_ADVISORY_LOCKS);
    const uniqueValues = new Set(values);

    expect(uniqueValues.size).toBe(values.length);
    expect(GATEWAY_SINGLETON_SESSION_LOCK_KEY).not.toBe(GATEWAY_EPOCH_XACT_LOCK_KEY);
  });

  it('formats lock keys as valid signed 64-bit integer strings for PostgreSQL bigint', () => {
    const int64Min = -(1n << 63n);
    const int64Max = (1n << 63n) - 1n;

    for (const key of Object.values(GATEWAY_ADVISORY_LOCKS)) {
      expect(key >= int64Min && key <= int64Max).toBe(true);
      expect(toPgBigintParam(key)).toBe(key.toString(10));
    }
  });

  it('rejects out-of-range 64-bit integers', () => {
    expect(() => toPgBigintParam(1n << 63n)).toThrow(RangeError);
    expect(() => toPgBigintParam(-(1n << 63n) - 1n)).toThrow(RangeError);
  });
});
