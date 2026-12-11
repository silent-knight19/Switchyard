import { describe, expect, it } from 'vitest';
import { rawEnvSchema } from './schema.js';

function makeValidProductionEnv(overrides: Record<string, string> = {}): Record<string, string> {
  return {
    NODE_ENV: 'production',
    PORT: '3000',
    HOST: '127.0.0.1',
    POSTGRES_HOST: 'pg.internal.example',
    POSTGRES_PORT: '5432',
    POSTGRES_DB: 'switchyard',
    POSTGRES_USER: 'gateway_app',
    POSTGRES_PASSWORD: 'strong_pg_password_123',
    REDIS_HOST: 'redis.internal.example',
    REDIS_PORT: '6379',
    REDIS_USER: 'switchyard_app',
    REDIS_PASSWORD: 'strong_redis_password_123',
    REDIS_MAXMEMORY_POLICY: 'noeviction',
    REDIS_TLS: 'true',
    COOKIE_SECURE: 'true',
    TLS_VERIFY: 'true',
    MOCK_PROVIDER_ENABLED: 'false',
    DEMO_SEEDING_ENABLED: 'false',
    BROWSER_ORIGIN: 'https://app.switchyard.example',
    MASTER_KEK_V1: Buffer.alloc(32, 1).toString('base64url'),
    ACTIVE_KEK_VERSION: '1',
    ...overrides,
  };
}

describe('SW-4.7.2 Production Configuration & Trust Boundaries', () => {
  it('accepts a valid hardened production configuration', () => {
    const result = rawEnvSchema.safeParse(makeValidProductionEnv());
    if (!result.success) {
      throw new Error(JSON.stringify(result.error.issues));
    }
    expect(result.success).toBe(true);
  });

  it('rejects mock-provider and demo seeding in production', () => {
    const withMock = rawEnvSchema.safeParse(
      makeValidProductionEnv({ MOCK_PROVIDER_ENABLED: 'true' }),
    );
    expect(withMock.success).toBe(false);

    const withDemo = rawEnvSchema.safeParse(
      makeValidProductionEnv({ DEMO_SEEDING_ENABLED: 'true' }),
    );
    expect(withDemo.success).toBe(false);
  });

  it('requires TLS, secure cookies, and Redis noeviction in production', () => {
    const noCookieSecure = rawEnvSchema.safeParse(
      makeValidProductionEnv({ COOKIE_SECURE: 'false' }),
    );
    expect(noCookieSecure.success).toBe(false);

    const noTlsVerify = rawEnvSchema.safeParse(makeValidProductionEnv({ TLS_VERIFY: 'false' }));
    expect(noTlsVerify.success).toBe(false);

    const badEviction = rawEnvSchema.safeParse(
      makeValidProductionEnv({ REDIS_MAXMEMORY_POLICY: 'allkeys-lru' }),
    );
    expect(badEviction.success).toBe(false);
  });

  it('requires canonical HTTPS BROWSER_ORIGIN and rejects loopback in production', () => {
    const httpOrigin = rawEnvSchema.safeParse(
      makeValidProductionEnv({ BROWSER_ORIGIN: 'http://app.switchyard.example' }),
    );
    expect(httpOrigin.success).toBe(false);

    const loopbackOrigin = rawEnvSchema.safeParse(
      makeValidProductionEnv({ BROWSER_ORIGIN: 'https://127.0.0.1:3000' }),
    );
    expect(loopbackOrigin.success).toBe(false);
  });

  it('validates EXACT_CACHE_HMAC_SECRET length and production inference requirements', () => {
    const shortSecret = rawEnvSchema.safeParse(
      makeValidProductionEnv({ EXACT_CACHE_HMAC_SECRET: 'too-short' }),
    );
    expect(shortSecret.success).toBe(false);

    const weakProdSecret = rawEnvSchema.safeParse(
      makeValidProductionEnv({
        OPENAI_PROVIDER_ENABLED: 'true',
        EXACT_CACHE_HMAC_SECRET: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      }),
    );
    expect(weakProdSecret.success).toBe(false);

    const missingInProdOpenAi = rawEnvSchema.safeParse(
      makeValidProductionEnv({ OPENAI_PROVIDER_ENABLED: 'true' }),
    );
    expect(missingInProdOpenAi.success).toBe(false);

    const validProdOpenAi = rawEnvSchema.safeParse(
      makeValidProductionEnv({
        OPENAI_PROVIDER_ENABLED: 'true',
        EXACT_CACHE_HMAC_SECRET: 'fixture-exact-cache-hmac-key-0123456789',
      }),
    );
    expect(validProdOpenAi.success).toBe(true);
  });
});
