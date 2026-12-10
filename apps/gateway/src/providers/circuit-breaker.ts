import { randomUUID } from 'node:crypto';
import type { Redis } from 'ioredis';
import type { NormalizedAttemptResult } from './contracts.js';
import { PolicyError } from '../policies/ip-throttle.js';

const ENTER = `
local stamp = redis.call('TIME')
local now = tonumber(stamp[1]) * 1000 + math.floor(tonumber(stamp[2]) / 1000)
local untilMs = redis.call('HGET', KEYS[1], 'openUntil')
if not untilMs then return 'CLOSED' end
if tonumber(untilMs) > now then return 'OPEN' end
if redis.call('SET', KEYS[2], ARGV[1], 'NX', 'PX', ARGV[2]) then return 'HALF_OPEN' end
return 'OPEN'
`;

const FINISH = `
local nowStamp = redis.call('TIME')
local now = tonumber(nowStamp[1]) * 1000 + math.floor(tonumber(nowStamp[2]) / 1000)
local outcome, threshold, cooldown, retryAfter, permit = ARGV[1], tonumber(ARGV[2]),
  tonumber(ARGV[3]), tonumber(ARGV[4]), ARGV[5]
local openUntil = redis.call('HGET', KEYS[1], 'openUntil')
if permit ~= '' then
  if redis.call('GET', KEYS[2]) ~= permit then return end
  redis.call('DEL', KEYS[2])
  if outcome == 'healthy' then redis.call('DEL', KEYS[1]); return end
  if outcome == 'neutral' then return end
elseif openUntil then
  return
end
if outcome == 'healthy' then redis.call('DEL', KEYS[1]); return end
if outcome == 'neutral' then return end
local count = redis.call('HINCRBY', KEYS[1], 'failures', 1)
if permit ~= '' or count >= threshold or retryAfter > 0 then
  redis.call('HSET', KEYS[1], 'openUntil', now + math.max(cooldown, retryAfter))
end
redis.call('PEXPIRE', KEYS[1], math.max(cooldown, retryAfter) + 60000)
`;

export function isRetryableAttempt(result: NormalizedAttemptResult): boolean {
  return (
    (result.outcome === 'pre_token_error' || result.outcome === 'pre_token_timeout') &&
    result.retryableUpstream === true
  );
}

export class ProviderCircuitBreaker {
  constructor(
    private readonly redis: Redis,
    private readonly threshold = 5,
    private readonly cooldownMs = 30_000,
  ) {}

  async acquire(orgId: string, provider: string) {
    const key = `provider-circuit:${orgId}:${provider}`;
    const probeKey = `${key}:probe`;
    const token = randomUUID();
    const state = await this.redis.eval(ENTER, 2, key, probeKey, token, 16_000);
    if (state !== 'CLOSED' && state !== 'HALF_OPEN') {
      throw new PolicyError({
        code: 'PROVIDER_CIRCUIT_OPEN',
        message: 'Provider temporarily unavailable',
        httpStatus: 503,
        retryable: true,
      });
    }
    return async (result: NormalizedAttemptResult) => {
      const outcome =
        result.outcome === 'completed'
          ? 'healthy'
          : result.retryableUpstream
            ? 'failure'
            : 'neutral';
      await this.redis.eval(
        FINISH,
        2,
        key,
        probeKey,
        outcome,
        this.threshold,
        this.cooldownMs,
        result.retryAfterMs ?? 0,
        state === 'HALF_OPEN' ? token : '',
      );
    };
  }
}
