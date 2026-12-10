import net from 'node:net';
import type { Redis } from 'ioredis';
import { sanitizeClientIp } from '../auth/rate-limiter.js';

export class PolicyError extends Error {
  public readonly code: string;
  public readonly httpStatus: number;
  public readonly retryable: boolean;
  public readonly details?: Record<string, unknown>;

  constructor(params: {
    code: string;
    message: string;
    httpStatus: number;
    retryable: boolean;
    details?: Record<string, unknown>;
  }) {
    super(params.message);
    this.name = 'PolicyError';
    this.code = params.code;
    this.httpStatus = params.httpStatus;
    this.retryable = params.retryable;
    if (params.details !== undefined) {
      this.details = params.details;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface TrustedProxyConfig {
  /** Exact IP addresses (IPv4 or IPv6) of trusted reverse proxies. */
  readonly trustedProxies: readonly string[];
  /** When true, trusts X-Forwarded-For / X-Real-IP from any remoteAddress. */
  readonly trustAllProxies?: boolean;
}

export const DEFAULT_TRUSTED_PROXY_CONFIG: TrustedProxyConfig = {
  trustedProxies: [],
  trustAllProxies: false,
};

export interface IpThrottlePolicy {
  readonly maxRequests: number;
  readonly windowSeconds: number;
}

export const DEFAULT_IP_THROTTLE_POLICY: IpThrottlePolicy = {
  maxRequests: 120,
  windowSeconds: 60,
};

export interface IpThrottleResult {
  readonly allowed: boolean;
  readonly limit: number;
  readonly remaining: number;
  readonly retryAfterSeconds: number;
}

function normalizeIpSet(ips: readonly string[]): Set<string> {
  const set = new Set<string>();
  for (const raw of ips) {
    try {
      set.add(sanitizeClientIp(raw));
    } catch {
      // Ignore invalid entries in static config
    }
  }
  return set;
}

function isIpInList(ip: string, trustedSet: Set<string>): boolean {
  if (trustedSet.has(ip)) {
    return true;
  }
  // Handle IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice('::ffff:'.length);
    if (net.isIPv4(mapped) && trustedSet.has(mapped)) {
      return true;
    }
  }
  return false;
}

/**
 * Extracts and validates the client IP before DB key lookup.
 * Only inspects forwarding headers when `remoteAddress` belongs to a configured trusted proxy.
 * Walks X-Forwarded-For right-to-left, skipping trusted proxies, and returns the first untrusted IP.
 */
export function extractClientIp(
  remoteAddress: string,
  headers: Record<string, string | string[] | undefined>,
  config: TrustedProxyConfig = DEFAULT_TRUSTED_PROXY_CONFIG,
): string {
  const directIp = sanitizeClientIp(remoteAddress);
  const trustedSet = normalizeIpSet(config.trustedProxies);

  const isTrusted = Boolean(config.trustAllProxies) || isIpInList(directIp, trustedSet);
  if (!isTrusted) {
    return directIp;
  }

  const xffRaw = headers['x-forwarded-for'];
  const xffValue = Array.isArray(xffRaw) ? xffRaw.join(',') : xffRaw;
  if (typeof xffValue === 'string' && xffValue.trim().length > 0) {
    const hops = xffValue
      .split(',')
      .map((part) => part.trim())
      .filter((part) => part.length > 0);

    // Walk right-to-left: skip trusted proxy hops, return first untrusted client IP
    for (let i = hops.length - 1; i >= 0; i -= 1) {
      const hop = hops[i];
      if (!hop) continue;
      try {
        const sanitized = sanitizeClientIp(hop);
        if (config.trustAllProxies) {
          // When trusting all proxies, the leftmost valid IP is the client
          if (i === 0) return sanitized;
          continue;
        }
        if (!isIpInList(sanitized, trustedSet)) {
          return sanitized;
        }
      } catch {
        // Malformed hop in XFF: fail closed by falling back to directIp
        return directIp;
      }
    }
    return directIp;
  }

  const xRealIpRaw = headers['x-real-ip'];
  const xRealIp = Array.isArray(xRealIpRaw) ? xRealIpRaw[0] : xRealIpRaw;
  if (typeof xRealIp === 'string' && xRealIp.trim().length > 0) {
    try {
      return sanitizeClientIp(xRealIp);
    } catch {
      return directIp;
    }
  }

  return directIp;
}

/**
 * Atomic fixed-window IP throttle Lua script.
 * KEYS[1]: throttle key
 * ARGV[1]: windowSeconds
 * ARGV[2]: maxRequests
 * Returns: { allowed (0|1), count, ttlSeconds }
 */
const IP_THROTTLE_LUA = `
local count = redis.call('INCR', KEYS[1])
if count == 1 then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
local ttl = redis.call('TTL', KEYS[1])
if ttl < 0 then
  ttl = tonumber(ARGV[1])
  redis.call('EXPIRE', KEYS[1], ttl)
end
if count > tonumber(ARGV[2]) then
  return {0, count, ttl}
end
return {1, count, ttl}
`;

/**
 * Inexpensive Redis-backed per-IP throttle evaluated before DB virtual-key lookup (SW-2.5.1).
 * Fails closed with 503 SERVICE_UNAVAILABLE on Redis errors.
 */
export class IpThrottleService {
  private readonly redis: Redis;
  private readonly policy: IpThrottlePolicy;
  private readonly keyPrefix: string;

  constructor(
    redis: Redis,
    policy: IpThrottlePolicy = DEFAULT_IP_THROTTLE_POLICY,
    keyPrefix = 'policy:ip_throttle:',
  ) {
    this.redis = redis;
    this.policy = policy;
    this.keyPrefix = keyPrefix;
  }

  public async checkAndConsume(clientIp: string): Promise<IpThrottleResult> {
    const ip = sanitizeClientIp(clientIp);
    const key = `${this.keyPrefix}${ip}`;

    let rawResult: unknown;
    try {
      rawResult = await this.redis.eval(
        IP_THROTTLE_LUA,
        1,
        key,
        this.policy.windowSeconds,
        this.policy.maxRequests,
      );
    } catch (err) {
      throw new PolicyError({
        code: 'SERVICE_UNAVAILABLE',
        message: 'IP throttle service is unavailable',
        httpStatus: 503,
        retryable: true,
        details: { cause: err instanceof Error ? err.message : 'redis_error' },
      });
    }

    const [allowedInt, count, ttl] = rawResult as [number, number, number];
    const allowed = allowedInt === 1;
    const remaining = Math.max(0, this.policy.maxRequests - count);
    const retryAfterSeconds = allowed ? 0 : Math.max(1, ttl);

    return {
      allowed,
      limit: this.policy.maxRequests,
      remaining,
      retryAfterSeconds,
    };
  }

  public async assertAllowed(clientIp: string): Promise<IpThrottleResult> {
    const result = await this.checkAndConsume(clientIp);
    if (!result.allowed) {
      throw new PolicyError({
        code: 'IP_RATE_LIMITED',
        message: 'Too many requests from this IP address',
        httpStatus: 429,
        retryable: true,
        details: {
          limit: result.limit,
          remaining: result.remaining,
          retryAfterSeconds: result.retryAfterSeconds,
        },
      });
    }
    return result;
  }
}
