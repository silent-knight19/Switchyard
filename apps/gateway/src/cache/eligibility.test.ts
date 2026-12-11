import { describe, expect, it } from 'vitest';
import {
  DEFAULT_MAX_CACHED_RESPONSE_BYTES,
  evaluateExactCacheEligibility,
  type ExactCacheEligibilityContext,
} from './eligibility.js';

function eligibleContext(): ExactCacheEligibilityContext {
  return {
    exactCacheEnabled: true,
    storePayloads: true,
    cacheControlHeader: null,
    isTextOnly: true,
    temperature: 0,
    validModelCapability: true,
    responseCompleted: true,
    responseBytes: 1024,
  };
}

describe('SW-5.1.2 eligibility', () => {
  it('is disabled by default when context is empty', () => {
    expect(evaluateExactCacheEligibility({})).toEqual({
      eligible: false,
      reason: 'exact_cache_disabled',
    });
  });

  it('allows eligible text-only temperature=0 requests', () => {
    expect(evaluateExactCacheEligibility(eligibleContext())).toEqual({ eligible: true });
  });

  it('allows non-zero temperature when supported seed is provided', () => {
    expect(
      evaluateExactCacheEligibility({
        ...eligibleContext(),
        temperature: 0.7,
        seed: 12345,
        seedSupported: true,
      }),
    ).toEqual({ eligible: true });
  });

  it('rejects when storePayloads is false', () => {
    expect(evaluateExactCacheEligibility({ ...eligibleContext(), storePayloads: false })).toEqual({
      eligible: false,
      reason: 'store_payloads_disabled',
    });
  });

  it('rejects when Cache-Control contains no-store', () => {
    expect(
      evaluateExactCacheEligibility({
        ...eligibleContext(),
        cacheControlHeader: 'private, No-Store, max-age=0',
      }),
    ).toEqual({ eligible: false, reason: 'cache_control_no_store' });

    expect(
      evaluateExactCacheEligibility({
        ...eligibleContext(),
        cacheControlHeader: ['no-cache', 'no-store'],
      }),
    ).toEqual({ eligible: false, reason: 'cache_control_no_store' });
  });

  it('rejects non-text payloads', () => {
    expect(evaluateExactCacheEligibility({ ...eligibleContext(), isTextOnly: false })).toEqual({
      eligible: false,
      reason: 'non_text_payload',
    });
  });

  it('rejects non-deterministic sampling without supported seed', () => {
    expect(evaluateExactCacheEligibility({ ...eligibleContext(), temperature: 0.5 })).toEqual({
      eligible: false,
      reason: 'non_deterministic_sampling',
    });

    expect(
      evaluateExactCacheEligibility({
        ...eligibleContext(),
        temperature: 0.5,
        seed: 42,
        seedSupported: false,
      }),
    ).toEqual({ eligible: false, reason: 'non_deterministic_sampling' });
  });

  it('rejects invalid model or capability', () => {
    expect(
      evaluateExactCacheEligibility({ ...eligibleContext(), validModelCapability: false }),
    ).toEqual({ eligible: false, reason: 'invalid_model_capability' });
  });

  it('rejects incomplete responses and oversized responses', () => {
    expect(
      evaluateExactCacheEligibility({ ...eligibleContext(), responseCompleted: false }),
    ).toEqual({ eligible: false, reason: 'incomplete_response' });

    expect(evaluateExactCacheEligibility({ ...eligibleContext(), finishReason: 'length' })).toEqual(
      { eligible: false, reason: 'truncated_response' },
    );

    expect(
      evaluateExactCacheEligibility({
        ...eligibleContext(),
        responseBytes: DEFAULT_MAX_CACHED_RESPONSE_BYTES + 1,
      }),
    ).toEqual({ eligible: false, reason: 'response_too_large' });
  });
});
