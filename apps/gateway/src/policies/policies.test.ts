import { describe, expect, it, vi } from 'vitest';
import type { Redis } from 'ioredis';
import { extractClientIp, IpThrottleService, PolicyError } from './ip-throttle.js';
import { RedisTokenBucketLimiter } from './rate-limits.js';
import { assertModelAllowed, isModelAllowed, validateTokenLimits } from './concurrency.js';
import { validateDispatchRequest } from './request-validation.js';

describe('SW-2.5.1 extractClientIp & IpThrottleService', () => {
  it('ignores X-Forwarded-For when remoteAddress is not a trusted proxy', () => {
    const ip = extractClientIp(
      '198.51.100.10',
      { 'x-forwarded-for': '203.0.113.5' },
      { trustedProxies: ['10.0.0.1'] },
    );
    expect(ip).toBe('198.51.100.10');
  });

  it('walks X-Forwarded-For right-to-left skipping trusted proxies', () => {
    const ip = extractClientIp(
      '10.0.0.1',
      { 'x-forwarded-for': '203.0.113.5, 10.0.0.2' },
      { trustedProxies: ['10.0.0.1', '10.0.0.2'] },
    );
    expect(ip).toBe('203.0.113.5');
  });

  it('falls back to X-Real-IP when X-Forwarded-For is absent on trusted proxy', () => {
    const ip = extractClientIp(
      '10.0.0.1',
      { 'x-real-ip': '203.0.113.9' },
      { trustedProxies: ['10.0.0.1'] },
    );
    expect(ip).toBe('203.0.113.9');
  });

  it('fails closed with 503 when Redis throws during IP throttle check', async () => {
    const mockRedis = {
      eval: vi.fn().mockRejectedValue(new Error('ECONNREFUSED')),
    } as unknown as Redis;
    const service = new IpThrottleService(mockRedis, { maxRequests: 10, windowSeconds: 60 });

    await expect(service.assertAllowed('203.0.113.1')).rejects.toMatchObject({
      code: 'SERVICE_UNAVAILABLE',
      httpStatus: 503,
    });
  });

  it('throws 429 IP_RATE_LIMITED when Redis returns denied', async () => {
    const mockRedis = {
      eval: vi.fn().mockResolvedValue([0, 11, 42]),
    } as unknown as Redis;
    const service = new IpThrottleService(mockRedis, { maxRequests: 10, windowSeconds: 60 });

    await expect(service.assertAllowed('203.0.113.1')).rejects.toMatchObject({
      code: 'IP_RATE_LIMITED',
      httpStatus: 429,
      details: { limit: 10, remaining: 0, retryAfterSeconds: 42 },
    });
  });
});

describe('SW-2.5.2 RedisTokenBucketLimiter unit tests', () => {
  it('computes retryAfterSeconds when RPM bucket is exhausted', async () => {
    const mockRedis = {
      eval: vi.fn().mockResolvedValue([0, 0, 1500]),
    } as unknown as Redis;
    const limiter = new RedisTokenBucketLimiter(mockRedis);

    await expect(
      limiter.assertRpmAllowed('vk-1', { capacity: 10, refillPerMinute: 10 }),
    ).rejects.toMatchObject({
      code: 'RPM_LIMIT_EXCEEDED',
      httpStatus: 429,
      details: { retryAfterSeconds: 2 },
    });
  });

  it('skips Redis call on non-positive TPM refund', async () => {
    const evalMock = vi.fn();
    const limiter = new RedisTokenBucketLimiter({ eval: evalMock } as unknown as Redis);

    const res = await limiter.refundTpm('vk-1', 'att-1', 0, {
      capacity: 1000,
      refillPerMinute: 1000,
    });
    expect(res).toEqual({ refunded: false, alreadyRefunded: false, remaining: 1000 });
    expect(evalMock).not.toHaveBeenCalled();
  });
});

describe('SW-2.5.3 Model allowlist & token limits', () => {
  it('matches exact, provider wildcard, and global wildcard', () => {
    expect(
      isModelAllowed('mock', 'mock-deterministic-v1', {
        allowedModels: ['mock:mock-deterministic-v1'],
      }),
    ).toBe(true);
    expect(isModelAllowed('mock', 'mock-deterministic-v1', { allowedModels: ['mock:*'] })).toBe(
      true,
    );
    expect(isModelAllowed('mock', 'mock-deterministic-v1', { allowedModels: ['*'] })).toBe(true);
    expect(isModelAllowed('openai', 'gpt-4o', { allowedModels: ['mock:*'] })).toBe(false);
    expect(() => assertModelAllowed('openai', 'gpt-4o', { allowedModels: ['mock:*'] })).toThrow(
      PolicyError,
    );
  });

  it('rejects input or output tokens exceeding limits', () => {
    expect(() =>
      validateTokenLimits({
        estimatedInputTokens: 5000,
        requestedOutputTokens: 500,
        modelMaxOutputTokens: 4096,
        policy: { maxInputTokens: 4000 },
      }),
    ).toThrowError(/input tokens/i);

    expect(() =>
      validateTokenLimits({
        estimatedInputTokens: 100,
        requestedOutputTokens: 2048,
        modelMaxOutputTokens: 4096,
        policy: { maxOutputTokens: 1024 },
      }),
    ).toThrowError(/output tokens/i);
  });
});

describe('SW-2.5.4 Request validation & PII-redaction guard', () => {
  it('accepts a valid strict dispatch request', () => {
    const req = validateDispatchRequest(
      {
        model: 'mock:mock-deterministic-v1',
        messages: [{ role: 'user', content: 'Hello' }],
        max_tokens: 128,
      },
      128,
    );
    expect(req.model).toBe('mock:mock-deterministic-v1');
  });

  it('rejects oversized payload with 413', () => {
    expect(() =>
      validateDispatchRequest(
        { model: 'mock:mock-deterministic-v1', messages: [{ role: 'user', content: 'hi' }] },
        2_000_000,
        { maxBodyBytes: 1024, maxMessages: 10 },
      ),
    ).toThrowError(/exceeds maximum allowed/i);
  });

  it('rejects unknown fields with 400 INVALID_REQUEST', () => {
    expect(() =>
      validateDispatchRequest(
        {
          model: 'mock:mock-deterministic-v1',
          messages: [{ role: 'user', content: 'hi' }],
          unexpected_field: true,
        },
        100,
      ),
    ).toThrow(PolicyError);
  });

  it('rejects dispatch requiring PII redaction until Phase 3', () => {
    expect(() =>
      validateDispatchRequest(
        {
          model: 'mock:mock-deterministic-v1',
          messages: [{ role: 'user', content: 'my ssn is 123-45-6789' }],
          pii_redaction: true,
        },
        100,
      ),
    ).toThrowError(/Phase 3/i);

    expect(() =>
      validateDispatchRequest(
        {
          model: 'mock:mock-deterministic-v1',
          messages: [{ role: 'user', content: 'hello' }],
        },
        100,
        { maxBodyBytes: 1024, maxMessages: 10, requirePiiRedaction: true },
      ),
    ).toThrowError(/Phase 3/i);
  });
});
