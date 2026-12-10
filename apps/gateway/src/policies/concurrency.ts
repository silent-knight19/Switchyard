import crypto from 'node:crypto';
import type { Redis } from 'ioredis';
import { PolicyError } from './ip-throttle.js';

export interface ModelAllowlistPolicy {
  /** Allowed model identifiers (e.g. "mock:mock-deterministic-v1", "mock:*", or "*"). */
  readonly allowedModels?: readonly string[];
  /** When true, an empty/undefined allowlist denies all models. */
  readonly requireAllowlist?: boolean;
}

export function isModelAllowed(
  provider: string,
  modelId: string,
  policy: ModelAllowlistPolicy = {},
): boolean {
  const allowlist = policy.allowedModels;
  if (!allowlist || allowlist.length === 0) {
    return !policy.requireAllowlist;
  }

  const fullId = `${provider}:${modelId}`;
  for (const entry of allowlist) {
    if (entry === '*' || entry === `${provider}:*` || entry === fullId || entry === modelId) {
      return true;
    }
  }
  return false;
}

export function assertModelAllowed(
  provider: string,
  modelId: string,
  policy: ModelAllowlistPolicy = {},
): void {
  if (!isModelAllowed(provider, modelId, policy)) {
    throw new PolicyError({
      code: 'MODEL_NOT_ALLOWED',
      message: `Model '${provider}:${modelId}' is not permitted by policy`,
      httpStatus: 403,
      retryable: false,
      details: { provider, modelId },
    });
  }
}

export interface TokenLimitPolicy {
  readonly maxInputTokens?: number;
  readonly maxOutputTokens?: number;
}

export interface TokenLimitCheckInput {
  readonly estimatedInputTokens: number;
  readonly requestedOutputTokens: number;
  readonly modelMaxOutputTokens: number;
  readonly policy?: TokenLimitPolicy;
}

export function validateTokenLimits(input: TokenLimitCheckInput): void {
  const { estimatedInputTokens, requestedOutputTokens, modelMaxOutputTokens, policy } = input;

  if (policy?.maxInputTokens !== undefined && estimatedInputTokens > policy.maxInputTokens) {
    throw new PolicyError({
      code: 'INPUT_TOKEN_LIMIT_EXCEEDED',
      message: `Estimated input tokens (${estimatedInputTokens}) exceed policy limit (${policy.maxInputTokens})`,
      httpStatus: 400,
      retryable: false,
      details: { estimatedInputTokens, maxInputTokens: policy.maxInputTokens },
    });
  }

  const effectiveMaxOutput =
    policy?.maxOutputTokens !== undefined
      ? Math.min(modelMaxOutputTokens, policy.maxOutputTokens)
      : modelMaxOutputTokens;

  if (requestedOutputTokens > effectiveMaxOutput) {
    throw new PolicyError({
      code: 'OUTPUT_TOKEN_LIMIT_EXCEEDED',
      message: `Requested output tokens (${requestedOutputTokens}) exceed limit (${effectiveMaxOutput})`,
      httpStatus: 400,
      retryable: false,
      details: { requestedOutputTokens, maxOutputTokens: effectiveMaxOutput },
    });
  }
}

export interface ConcurrencyLimits {
  readonly global?: number;
  readonly org?: number;
  readonly virtualKey?: number;
  readonly provider?: number;
}

export interface ConcurrencyScopeIds {
  readonly orgId?: string;
  readonly virtualKeyId?: string;
  readonly provider?: string;
}

export interface ConcurrencyLease {
  readonly leaseId: string;
  readonly keys: readonly string[];
}

export interface ConcurrencyAcquireResult {
  readonly allowed: boolean;
  readonly exceededScope?: 'global' | 'org' | 'virtualKey' | 'provider';
  readonly lease?: ConcurrencyLease;
}

const CONCURRENCY_ACQUIRE_LUA = `
local ttl = tonumber(ARGV[1])
local lease_id = ARGV[2]
local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
local expires = now + ttl * 1000

for i = 1, #KEYS do
  local active = redis.call('ZCOUNT', KEYS[i], '(' .. now, '+inf')
  if active >= tonumber(ARGV[i + 2]) then
    return {0, i}
  end
end

for i = 1, #KEYS do
  redis.call('ZREMRANGEBYSCORE', KEYS[i], '-inf', now)
  redis.call('ZADD', KEYS[i], expires, lease_id)
  redis.call('EXPIRE', KEYS[i], ttl)
end
return {1, 0}
`;

const CONCURRENCY_RELEASE_LUA = `
for i = 1, #KEYS do
  redis.call('ZSCORE', KEYS[i], ARGV[1])
end

local removed = 0
for i = 1, #KEYS do
  removed = removed + redis.call('ZREM', KEYS[i], ARGV[1])
end
return removed > 0 and 1 or 0
`;

/**
 * Atomic Redis concurrency limiter for global, org, virtual-key, and provider scopes (SW-2.5.3).
 */
export class ConcurrencyLimiter {
  private readonly redis: Redis;
  private readonly keyPrefix: string;
  private readonly leaseTtlSeconds: number;

  constructor(redis: Redis, keyPrefix = 'policy:concurrency:', leaseTtlSeconds = 300) {
    if (!Number.isSafeInteger(leaseTtlSeconds) || leaseTtlSeconds <= 0) {
      throw new RangeError('Concurrency lease TTL must be a positive integer');
    }
    this.redis = redis;
    this.keyPrefix = keyPrefix;
    this.leaseTtlSeconds = leaseTtlSeconds;
  }

  public async acquire(
    limits: ConcurrencyLimits,
    scopes: ConcurrencyScopeIds,
  ): Promise<ConcurrencyAcquireResult> {
    const entries: Array<{
      scope: 'global' | 'org' | 'virtualKey' | 'provider';
      key: string;
      limit: number;
    }> = [];

    if (limits.global !== undefined) {
      entries.push({ scope: 'global', key: `${this.keyPrefix}global`, limit: limits.global });
    }
    if (limits.org !== undefined && scopes.orgId) {
      entries.push({
        scope: 'org',
        key: `${this.keyPrefix}org:${scopes.orgId}`,
        limit: limits.org,
      });
    }
    if (limits.virtualKey !== undefined && scopes.virtualKeyId) {
      entries.push({
        scope: 'virtualKey',
        key: `${this.keyPrefix}vk:${scopes.virtualKeyId}`,
        limit: limits.virtualKey,
      });
    }
    if (limits.provider !== undefined && scopes.provider) {
      entries.push({
        scope: 'provider',
        key: `${this.keyPrefix}provider:${scopes.provider}`,
        limit: limits.provider,
      });
    }

    const configuredScopes = Object.values(limits).filter((limit) => limit !== undefined);
    if (
      configuredScopes.length !== entries.length ||
      configuredScopes.some((limit) => !Number.isSafeInteger(limit) || limit <= 0)
    ) {
      throw new PolicyError({
        code: 'CONFIGURATION_ERROR',
        message: 'Concurrency limits require positive integer limits and scope identifiers',
        httpStatus: 500,
        retryable: false,
      });
    }

    const leaseId = crypto.randomUUID();
    if (entries.length === 0) {
      return { allowed: true, lease: { leaseId, keys: [] } };
    }

    const keys = entries.map((e) => e.key);
    const args = [this.leaseTtlSeconds, leaseId, ...entries.map((e) => e.limit)];

    let rawResult: unknown;
    try {
      rawResult = await this.redis.eval(CONCURRENCY_ACQUIRE_LUA, keys.length, ...keys, ...args);
    } catch (err) {
      throw new PolicyError({
        code: 'SERVICE_UNAVAILABLE',
        message: 'Concurrency limiter service is unavailable',
        httpStatus: 503,
        retryable: true,
        details: { cause: err instanceof Error ? err.message : 'redis_error' },
      });
    }

    const [allowedInt, exceededIndex] = rawResult as [number, number];
    if (allowedInt === 1) {
      return {
        allowed: true,
        lease: { leaseId, keys },
      };
    }

    const exceededEntry = entries[exceededIndex - 1];
    return exceededEntry
      ? { allowed: false, exceededScope: exceededEntry.scope }
      : { allowed: false };
  }

  public async assertAcquire(
    limits: ConcurrencyLimits,
    scopes: ConcurrencyScopeIds,
  ): Promise<ConcurrencyLease> {
    const res = await this.acquire(limits, scopes);
    if (!res.allowed || !res.lease) {
      throw new PolicyError({
        code: 'CONCURRENCY_LIMIT_EXCEEDED',
        message: `Concurrency limit exceeded for scope '${res.exceededScope ?? 'unknown'}'`,
        httpStatus: 429,
        retryable: true,
        details: { exceededScope: res.exceededScope },
      });
    }
    return res.lease;
  }

  public async release(lease: ConcurrencyLease): Promise<boolean> {
    if (lease.keys.length === 0) {
      return true;
    }
    try {
      const res = (await this.redis.eval(
        CONCURRENCY_RELEASE_LUA,
        lease.keys.length,
        ...lease.keys,
        lease.leaseId,
      )) as number;
      return res === 1;
    } catch (err) {
      throw new PolicyError({
        code: 'SERVICE_UNAVAILABLE',
        message: 'Concurrency limiter service is unavailable',
        httpStatus: 503,
        retryable: true,
        details: { cause: err instanceof Error ? err.message : 'redis_error' },
      });
    }
  }
}
