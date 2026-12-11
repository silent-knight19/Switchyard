import { describe, expect, it, vi } from 'vitest';
import fastify from 'fastify';
import {
  decodeTraceCursor,
  encodeTraceCursor,
  ObservabilityError,
  ObservabilityService,
  parseIsoDate,
  parsePageLimit,
  resolveDateRange,
  validateBillingPeriod,
} from './observability.js';
import { registerObservabilityRoutes } from '../routes/observability.js';
import type pg from 'pg';

describe('SW-4.1: ObservabilityService unit validation & cursor helpers', () => {
  it('validates billingPeriod format and defaults to current UTC month', () => {
    expect(validateBillingPeriod(undefined)).toMatch(/^[0-9]{4}-(0[1-9]|1[0-2])$/);
    expect(validateBillingPeriod('')).toMatch(/^[0-9]{4}-(0[1-9]|1[0-2])$/);
    expect(validateBillingPeriod('2026-12')).toBe('2026-12');
    expect(() => validateBillingPeriod('2026-13')).toThrow(ObservabilityError);
    expect(() => validateBillingPeriod('2026-00')).toThrow(ObservabilityError);
    expect(() => validateBillingPeriod('invalid')).toThrow(ObservabilityError);
  });

  it('validates ISO dates and date ranges (bounded to 90 days)', () => {
    const now = new Date('2026-12-10T12:00:00.000Z');
    const def = resolveDateRange(undefined, undefined, now);
    expect(def.to.toISOString()).toBe('2026-12-10T12:00:00.000Z');
    expect(def.from.toISOString()).toBe('2026-12-09T12:00:00.000Z');

    expect(() => parseIsoDate('not-a-date', 'from')).toThrow(ObservabilityError);
    expect(() => resolveDateRange('2026-12-11T00:00:00Z', '2026-12-10T00:00:00Z', now)).toThrow(
      ObservabilityError,
    );
    expect(() => resolveDateRange('2026-01-01T00:00:00Z', '2026-12-10T00:00:00Z', now)).toThrow(
      ObservabilityError,
    );
  });

  it('encodes and decodes keyset trace cursors and rejects invalid cursors', () => {
    const cursor = {
      createdAt: '2026-12-10T12:00:00.000Z',
      requestId: '11111111-1111-4111-8111-111111111111',
    };
    const encoded = encodeTraceCursor(cursor);
    expect(decodeTraceCursor(encoded)).toEqual(cursor);
    const precise = { ...cursor, createdAt: '2026-12-10T12:00:00.000123Z' };
    expect(decodeTraceCursor(encodeTraceCursor(precise))).toEqual(precise);

    expect(() => decodeTraceCursor('')).toThrow(ObservabilityError);
    expect(() => decodeTraceCursor('not-valid-base64-json')).toThrow(ObservabilityError);
    expect(() =>
      decodeTraceCursor(
        Buffer.from(JSON.stringify({ createdAt: 'bad', requestId: cursor.requestId })).toString(
          'base64url',
        ),
      ),
    ).toThrow(ObservabilityError);
    expect(() =>
      decodeTraceCursor(
        Buffer.from(JSON.stringify({ createdAt: cursor.createdAt, requestId: 'bad' })).toString(
          'base64url',
        ),
      ),
    ).toThrow(ObservabilityError);
  });

  it('validates bounded page limits', () => {
    expect(parsePageLimit(undefined)).toBe(50);
    expect(parsePageLimit('25')).toBe(25);
    expect(parsePageLimit(100)).toBe(100);
    expect(() => parsePageLimit(0)).toThrow(ObservabilityError);
    expect(() => parsePageLimit(101)).toThrow(ObservabilityError);
    expect(() => parsePageLimit('abc')).toThrow(ObservabilityError);
  });

  it('routes map ObservabilityError to 400/404/503', async () => {
    const app = fastify();
    app.addHook('onRequest', async (req) => {
      req.principal = {
        type: 'browser',
        userId: '11111111-1111-4111-8111-111111111111',
        orgId: '22222222-2222-4222-8222-222222222222',
        role: 'member',
      };
    });

    const mockService = {
      getUsageBudgetSummary: vi
        .fn()
        .mockRejectedValue(new ObservabilityError('INVALID_INPUT', 'bad')),
      getAggregates: vi.fn().mockRejectedValue(new ObservabilityError('DATABASE_ERROR', 'db down')),
      listTraces: vi.fn().mockResolvedValue({ items: [], nextCursor: null, hasMore: false }),
      getRequestDetail: vi.fn().mockRejectedValue(new ObservabilityError('NOT_FOUND', 'missing')),
    } as unknown as ObservabilityService;

    await registerObservabilityRoutes(app, { pool: {} as pg.Pool, service: mockService });

    const r1 = await app.inject({ method: 'GET', url: '/api/observability/usage' });
    expect(r1.statusCode).toBe(400);

    const r2 = await app.inject({ method: 'GET', url: '/api/observability/aggregates' });
    expect(r2.statusCode).toBe(503);

    const r3 = await app.inject({ method: 'GET', url: '/api/observability/traces' });
    expect(r3.statusCode).toBe(200);
    expect(r3.json()).toEqual({ items: [], nextCursor: null, hasMore: false });

    const r4 = await app.inject({
      method: 'GET',
      url: '/api/observability/requests/33333333-3333-4333-8333-333333333333',
    });
    expect(r4.statusCode).toBe(404);

    await app.close();
  });
});
