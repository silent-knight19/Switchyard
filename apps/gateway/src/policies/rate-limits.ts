import type { Redis } from 'ioredis';
import { PolicyError } from './ip-throttle.js';

export interface TokenBucketConfig {
  /** Maximum burst capacity in whole tokens (requests for RPM, tokens for TPM). */
  readonly capacity: number;
  /** Refill rate per minute in whole tokens. */
  readonly refillPerMinute: number;
  /** Bounded TTL in seconds after inactivity. */
  readonly inactiveTtlSeconds?: number;
}

export interface TokenBucketResult {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly capacity: number;
  readonly retryAfterSeconds: number;
}

export interface TpmRefundResult {
  readonly refunded: boolean;
  readonly alreadyRefunded: boolean;
  readonly remaining: number;
}

// Whole token arithmetic. Each token has 60,000 units, so each millisecond
// adds exactly refillPerMinute units without discarding fractional refills.
const TOKEN_BUCKET_COMMON_LUA = `
local units_per_token = 60000
local cap = tonumber(ARGV[1]) * units_per_token
local refill = tonumber(ARGV[2])
local ttl = tonumber(ARGV[4])
local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
local data = redis.call('HMGET', KEYS[1], 'balance_units', 'last_ms')
local balance = tonumber(data[1])
local last = tonumber(data[2])
if not balance and not last and not data[1] and not data[2] then
  balance = cap
  last = now
elseif not balance or balance < 0 or math.floor(balance) ~= balance or not last
   or last < 0 or math.floor(last) ~= last then
  return redis.error_reply('Invalid token bucket state')
end
local elapsed = math.min(math.max(0, now - last), math.ceil(cap / refill))
balance = math.min(cap, balance + elapsed * refill)
if now < last then now = last end
`;

const TOKEN_BUCKET_CONSUME_LUA = `
${TOKEN_BUCKET_COMMON_LUA}
local cost = tonumber(ARGV[3]) * units_per_token
local refundable = ARGV[5]
if KEYS[2] and redis.call('EXISTS', KEYS[2]) ~= 0 then
  return {0, math.floor(balance / units_per_token), 0}
end
if balance < cost then
  return {0, math.floor(balance / units_per_token), math.ceil((cost - balance) / refill)}
end
balance = balance - cost
redis.call('HSET', KEYS[1], 'balance_units', balance, 'last_ms', now)
redis.call('EXPIRE', KEYS[1], ttl)
if KEYS[2] then
  redis.call('SET', KEYS[2], refundable, 'EX', ttl)
end
return {1, math.floor(balance / units_per_token), 0}
`;

const TPM_REFUND_LUA = `
${TOKEN_BUCKET_COMMON_LUA}
local reservation = redis.call('GET', KEYS[2])
if reservation == 'refunded' then
  return {0, 1, math.floor(balance / units_per_token)}
end
local refund = tonumber(ARGV[3])
local maximum = tonumber(reservation)
if not maximum or refund > maximum or not data[1] then
  return {0, 0, math.floor(balance / units_per_token)}
end
balance = math.min(cap, balance + refund * units_per_token)
redis.call('SET', KEYS[2], 'refunded', 'KEEPTTL')
redis.call('HSET', KEYS[1], 'balance_units', balance, 'last_ms', now)
redis.call('EXPIRE', KEYS[1], ttl)
return {1, 0, math.floor(balance / units_per_token)}
`;

const MAX_BUCKET_VALUE = 2_147_483_647;

function bucketTtl(config: TokenBucketConfig): number {
  return Math.max(
    config.inactiveTtlSeconds ?? 60,
    Math.ceil((config.capacity * 60) / config.refillPerMinute),
  );
}

function validateBucketConfig(config: TokenBucketConfig): void {
  if (
    !Number.isInteger(config.capacity) ||
    config.capacity <= 0 ||
    config.capacity > MAX_BUCKET_VALUE
  ) {
    throw new PolicyError({
      code: 'CONFIGURATION_ERROR',
      message: 'Token bucket capacity must be a positive integer',
      httpStatus: 500,
      retryable: false,
    });
  }
  if (
    !Number.isInteger(config.refillPerMinute) ||
    config.refillPerMinute <= 0 ||
    config.refillPerMinute > MAX_BUCKET_VALUE
  ) {
    throw new PolicyError({
      code: 'CONFIGURATION_ERROR',
      message: 'Token bucket refillPerMinute must be a positive integer',
      httpStatus: 500,
      retryable: false,
    });
  }
  if (
    config.inactiveTtlSeconds !== undefined &&
    (!Number.isSafeInteger(config.inactiveTtlSeconds) || config.inactiveTtlSeconds <= 0)
  ) {
    throw new PolicyError({
      code: 'CONFIGURATION_ERROR',
      message: 'Invalid token bucket TTL',
      httpStatus: 500,
      retryable: false,
    });
  }
}

/**
 * Atomic Redis token-bucket rate limiter for RPM and TPM (SW-2.5.2).
 * Uses Redis TIME, integer refill arithmetic, bounded TTLs, and idempotent attempt-scoped TPM refunds.
 */
export class RedisTokenBucketLimiter {
  private readonly redis: Redis;
  private readonly keyPrefix: string;

  constructor(redis: Redis, keyPrefix = 'policy:ratelimit:') {
    this.redis = redis;
    this.keyPrefix = keyPrefix;
  }

  public async consumeRpm(
    scopeId: string,
    config: TokenBucketConfig,
    cost = 1,
  ): Promise<TokenBucketResult> {
    return this.consume(`rpm:${scopeId}`, config, cost);
  }

  public async consumeTpm(
    scopeId: string,
    config: TokenBucketConfig,
    estimatedTotalTokens: number,
    reservation?: { attemptId: string; refundableTokens: number },
  ): Promise<TokenBucketResult> {
    return this.consume(`tpm:${scopeId}`, config, estimatedTotalTokens, reservation);
  }

  public async assertRpmAllowed(
    scopeId: string,
    config: TokenBucketConfig,
    cost = 1,
  ): Promise<TokenBucketResult> {
    const res = await this.consumeRpm(scopeId, config, cost);
    if (!res.allowed) {
      throw new PolicyError({
        code: 'RPM_LIMIT_EXCEEDED',
        message: 'Requests per minute limit exceeded',
        httpStatus: 429,
        retryable: true,
        details: {
          limitType: 'rpm',
          capacity: res.capacity,
          remaining: res.remaining,
          retryAfterSeconds: res.retryAfterSeconds,
        },
      });
    }
    return res;
  }

  public async assertTpmAllowed(
    scopeId: string,
    config: TokenBucketConfig,
    estimatedTotalTokens: number,
    reservation?: { attemptId: string; refundableTokens: number },
  ): Promise<TokenBucketResult> {
    const res = await this.consumeTpm(scopeId, config, estimatedTotalTokens, reservation);
    if (!res.allowed) {
      throw new PolicyError({
        code: 'TPM_LIMIT_EXCEEDED',
        message: 'Tokens per minute limit exceeded',
        httpStatus: 429,
        retryable: true,
        details: {
          limitType: 'tpm',
          capacity: res.capacity,
          remaining: res.remaining,
          retryAfterSeconds: res.retryAfterSeconds,
        },
      });
    }
    return res;
  }

  /**
   * Idempotent attempt-scoped refund of unused reserved output tokens.
   */
  public async refundTpm(
    scopeId: string,
    attemptId: string,
    refundTokens: number,
    config: TokenBucketConfig,
  ): Promise<TpmRefundResult> {
    validateBucketConfig(config);
    if (
      !Number.isSafeInteger(refundTokens) ||
      refundTokens <= 0 ||
      refundTokens > MAX_BUCKET_VALUE
    ) {
      return { refunded: false, alreadyRefunded: false, remaining: config.capacity };
    }

    const bucketKey = `${this.keyPrefix}tpm:${scopeId}`;
    const refundKey = `${bucketKey}:attempt:${attemptId}`;
    const ttlSeconds = bucketTtl(config);

    let rawResult: unknown;
    try {
      rawResult = await this.redis.eval(
        TPM_REFUND_LUA,
        2,
        bucketKey,
        refundKey,
        config.capacity,
        config.refillPerMinute,
        refundTokens,
        ttlSeconds,
      );
    } catch (err) {
      throw new PolicyError({
        code: 'SERVICE_UNAVAILABLE',
        message: 'Rate limiter service is unavailable',
        httpStatus: 503,
        retryable: true,
        details: { cause: err instanceof Error ? err.message : 'redis_error' },
      });
    }

    const [refundedInt, alreadyInt, remaining] = rawResult as [number, number, number];
    return {
      refunded: refundedInt === 1,
      alreadyRefunded: alreadyInt === 1,
      remaining,
    };
  }

  private async consume(
    bucketSuffix: string,
    config: TokenBucketConfig,
    cost: number,
    reservation?: { attemptId: string; refundableTokens: number },
  ): Promise<TokenBucketResult> {
    validateBucketConfig(config);
    if (!Number.isInteger(cost) || cost < 0 || cost > MAX_BUCKET_VALUE) {
      throw new PolicyError({
        code: 'INVALID_REQUEST',
        message: 'Token bucket cost must be a non-negative integer',
        httpStatus: 400,
        retryable: false,
      });
    }

    if (
      reservation &&
      (!reservation.attemptId ||
        !Number.isInteger(reservation.refundableTokens) ||
        reservation.refundableTokens < 0 ||
        reservation.refundableTokens > cost)
    ) {
      throw new PolicyError({
        code: 'INVALID_REQUEST',
        message: 'Invalid token refund reservation',
        httpStatus: 400,
        retryable: false,
      });
    }

    const key = `${this.keyPrefix}${bucketSuffix}`;
    const keys = reservation ? [key, `${key}:attempt:${reservation.attemptId}`] : [key];
    const ttlSeconds = bucketTtl(config);

    let rawResult: unknown;
    try {
      rawResult = await this.redis.eval(
        TOKEN_BUCKET_CONSUME_LUA,
        keys.length,
        ...keys,
        config.capacity,
        config.refillPerMinute,
        cost,
        ttlSeconds,
        reservation?.refundableTokens ?? 0,
      );
    } catch (err) {
      throw new PolicyError({
        code: 'SERVICE_UNAVAILABLE',
        message: 'Rate limiter service is unavailable',
        httpStatus: 503,
        retryable: true,
        details: { cause: err instanceof Error ? err.message : 'redis_error' },
      });
    }

    const [allowedInt, remaining, retryAfterMs] = rawResult as [number, number, number];
    const allowed = allowedInt === 1;
    const retryAfterSeconds = allowed ? 0 : Math.max(1, Math.ceil(retryAfterMs / 1000));

    return {
      allowed,
      remaining,
      capacity: config.capacity,
      retryAfterSeconds,
    };
  }
}
