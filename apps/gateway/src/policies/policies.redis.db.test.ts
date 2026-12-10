import crypto from 'node:crypto';
import Redis from 'ioredis';
import {
  startDisposableRedis,
  type DisposableRedisCluster,
} from '../auth/test/disposable-redis.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { IpThrottleService } from './ip-throttle.js';
import { RedisTokenBucketLimiter } from './rate-limits.js';
import { ConcurrencyLimiter } from './concurrency.js';

describe('SW-2.5 Policies Redis integration', () => {
  let redis: Redis;
  let cluster: DisposableRedisCluster;
  let testPrefix: string;

  beforeAll(async () => {
    cluster = await startDisposableRedis();
    redis = new Redis({
      host: cluster.host,
      port: cluster.port,
      username: cluster.appUsername,
      password: cluster.appPassword,
      maxRetriesPerRequest: 1,
      enableReadyCheck: true,
      lazyConnect: true,
    });
    await redis.connect();
    testPrefix = `test:sw25:${crypto.randomUUID()}:`;
  });

  afterAll(async () => {
    redis?.disconnect();
    await cluster?.stop();
  });

  it('SW-2.5.1 IpThrottleService enforces per-IP limit with bounded TTL', async () => {
    const throttle = new IpThrottleService(
      redis,
      { maxRequests: 3, windowSeconds: 30 },
      `${testPrefix}ip:`,
    );
    const ip = '203.0.113.42';

    const r1 = await throttle.checkAndConsume(ip);
    const r2 = await throttle.checkAndConsume(ip);
    const r3 = await throttle.checkAndConsume(ip);
    const r4 = await throttle.checkAndConsume(ip);

    expect(r1.allowed).toBe(true);
    expect(r1.remaining).toBe(2);
    expect(r2.allowed).toBe(true);
    expect(r3.allowed).toBe(true);
    expect(r3.remaining).toBe(0);
    expect(r4.allowed).toBe(false);
    expect(r4.retryAfterSeconds).toBeGreaterThan(0);

    const ttl = await redis.ttl(`${testPrefix}ip:${ip}`);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(30);
  });

  it('SW-2.5.2 RedisTokenBucketLimiter enforces RPM, TPM, and idempotent attempt-scoped refunds', async () => {
    const limiter = new RedisTokenBucketLimiter(redis, `${testPrefix}rl:`);
    const rpmConfig = { capacity: 2, refillPerMinute: 60, inactiveTtlSeconds: 60 };

    const rpm1 = await limiter.consumeRpm('vk-a', rpmConfig, 1);
    const rpm2 = await limiter.consumeRpm('vk-a', rpmConfig, 1);
    const rpm3 = await limiter.consumeRpm('vk-a', rpmConfig, 1);

    expect(rpm1.allowed).toBe(true);
    expect(rpm2.allowed).toBe(true);
    expect(rpm3.allowed).toBe(false);
    expect(rpm3.retryAfterSeconds).toBeGreaterThanOrEqual(1);

    const tpmConfig = { capacity: 1000, refillPerMinute: 600, inactiveTtlSeconds: 60 };
    const tpm1 = await limiter.consumeTpm('vk-a', tpmConfig, 800, {
      attemptId: 'attempt-1',
      refundableTokens: 300,
    });
    expect(tpm1.allowed).toBe(true);
    expect(tpm1.remaining).toBe(200);

    // Refund 300 unused output tokens for attempt-1
    expect((await limiter.refundTpm('vk-a', 'uncharged', 100, tpmConfig)).refunded).toBe(false);
    expect((await limiter.refundTpm('vk-a', 'attempt-1', 301, tpmConfig)).refunded).toBe(false);
    const refund1 = await limiter.refundTpm('vk-a', 'attempt-1', 300, tpmConfig);
    expect(refund1.refunded).toBe(true);
    expect(refund1.alreadyRefunded).toBe(false);
    expect(refund1.remaining).toBeGreaterThanOrEqual(500);

    // Duplicate refund for attempt-1 must be idempotent
    const refund2 = await limiter.refundTpm('vk-a', 'attempt-1', 300, tpmConfig);
    expect(refund2.refunded).toBe(false);
    expect(refund2.alreadyRefunded).toBe(true);
  });

  it('SW-2.5.3 ConcurrencyLimiter acquires atomically across scopes and releases idempotently', async () => {
    const limiter = new ConcurrencyLimiter(redis, `${testPrefix}conc:`, 60);
    const limits = { global: 5, org: 2, virtualKey: 1, provider: 3 };
    const scopes = { orgId: 'org-1', virtualKeyId: 'vk-1', provider: 'mock' };

    const acq1 = await limiter.acquire(limits, scopes);
    expect(acq1.allowed).toBe(true);
    expect(acq1.lease).toBeDefined();

    // Second acquire for same virtualKey (limit 1) must fail without incrementing org/global/provider
    const acq2 = await limiter.acquire(limits, scopes);
    expect(acq2.allowed).toBe(false);
    expect(acq2.exceededScope).toBe('virtualKey');

    const orgCount = await redis.zcard(`${testPrefix}conc:org:org-1`);
    expect(orgCount).toBe(1);

    // Release once
    const released1 = await limiter.release(acq1.lease!);
    expect(released1).toBe(true);

    // Duplicate release is idempotent
    const released2 = await limiter.release(acq1.lease!);
    expect(released2).toBe(false);

    // Now acquire succeeds again
    const acq3 = await limiter.acquire(limits, scopes);
    expect(acq3.allowed).toBe(true);
    await limiter.release(acq3.lease!);
  });

  it('does not count an expired lease or release a different active lease', async () => {
    const limiter = new ConcurrencyLimiter(redis, `${testPrefix}expiry:`, 60);
    const first = await limiter.acquire({ global: 1 }, {});
    expect(first.allowed).toBe(true);
    const lease = first.lease!;
    await redis.zadd(lease.keys[0]!, 0, lease.leaseId);
    const replacement = await limiter.acquire({ global: 1 }, {});
    expect(replacement.allowed).toBe(true);
    expect(await limiter.release(lease)).toBe(false);
    expect(await limiter.acquire({ global: 1 }, {})).toMatchObject({
      allowed: false,
      exceededScope: 'global',
    });
    expect(await limiter.release(replacement.lease!)).toBe(true);
  });
});
