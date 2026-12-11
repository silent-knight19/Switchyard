import { describe, expect, it } from 'vitest';
import {
  ATTEMPT_OUTCOMES,
  COST_STATUSES,
  GatewayError,
  LOGICAL_REQUEST_STATES,
  MOCK_DETERMINISTIC_MODEL,
  OPENAI_CHAT_MODEL,
  PROVIDER_ATTEMPT_STATUSES,
  REDIS_ATTEMPT_STATES,
  getModelPricing,
  hasModelPricing,
  resolveModelPricing,
} from '../index.js';

describe('SW-2.1.2 shared domain contracts', () => {
  it('defines canonical request, attempt, and cost state enums', () => {
    expect(LOGICAL_REQUEST_STATES).toEqual([
      'in_progress',
      'completed',
      'failed',
      'client_aborted',
      'interrupted',
    ]);
    expect(REDIS_ATTEMPT_STATES).toEqual([
      'NONE',
      'RESERVED_ACTIVE',
      'LEASE_EXPIRED_HOLD',
      'PENDING_SETTLE',
      'ACKED',
      'CANCELLED',
    ]);
    expect(PROVIDER_ATTEMPT_STATUSES).toEqual(['reserved', 'settled', 'interrupted']);
    expect(ATTEMPT_OUTCOMES).toEqual([
      'completed',
      'client_aborted',
      'pre_token_timeout',
      'pre_token_error',
      'mid_stream_error',
      'interrupted',
    ]);
    expect(COST_STATUSES).toEqual(['estimated', 'confirmed']);
  });

  it('serializes structured GatewayError cleanly', () => {
    const err = new GatewayError({
      code: 'BUDGET_EXCEEDED',
      message: 'Organization budget exceeded',
      httpStatus: 402,
      retryable: false,
      details: { period: '2026-04' },
    });

    expect(err.toJSON()).toEqual({
      code: 'BUDGET_EXCEEDED',
      message: 'Organization budget exceeded',
      httpStatus: 402,
      retryable: false,
      details: { period: '2026-04' },
    });
  });

  it('resolves deterministic priced mock model and rejects unknown/unpriced models', () => {
    expect(hasModelPricing('mock', 'mock-deterministic-v1')).toBe(true);
    const pricing = getModelPricing('mock', 'mock-deterministic-v1');
    expect(pricing).toEqual(MOCK_DETERMINISTIC_MODEL);
    expect(typeof pricing.inputMicrodollarsPerMillion).toBe('bigint');
    expect(typeof pricing.outputMicrodollarsPerMillion).toBe('bigint');

    expect(hasModelPricing('unknown', 'gpt-99')).toBe(false);
    expect(() => getModelPricing('unknown', 'gpt-99')).toThrow(GatewayError);

    expect(resolveModelPricing('gpt-5.4-mini-2026-03-17')).toEqual(OPENAI_CHAT_MODEL);
    expect(resolveModelPricing('openai:gpt-5.4-mini-2026-03-17')).toEqual(OPENAI_CHAT_MODEL);
    expect(resolveModelPricing('mock-deterministic-v1', 'openai')).toEqual(
      MOCK_DETERMINISTIC_MODEL,
    );
    expect(() => resolveModelPricing('unknown-model')).toThrow(GatewayError);
  });
});
