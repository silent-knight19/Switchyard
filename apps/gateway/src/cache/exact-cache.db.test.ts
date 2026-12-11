import Redis from 'ioredis';
import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { MOCK_DETERMINISTIC_MODEL } from '@switchyard/shared';
import { generateKeyMaterial } from '../auth/virtual-key.js';
import {
  startDisposableRedis,
  type DisposableRedisCluster,
} from '../auth/test/disposable-redis.js';
import { runMigrations } from '../db/migrate.js';
import { withTenant } from '../db/tenant.js';
import {
  bootstrapDatabase,
  createDisposableDatabase,
  createRolePasswords,
  roleConnectionString,
  startDisposableCluster,
  type DisposableCluster,
  type DisposableDatabase,
} from '../db/test/disposable-pg.js';
import { GLOBAL_ADMISSION_GATE_KEY, GLOBAL_ADMISSION_GENERATION_KEY } from '../redis/keys.js';
import { inspectRedisRunId } from '../redis/safety.js';
import { startServer, StartupError, type RunningGatewayServerContext } from '../server.js';
import { ExactCacheRepository } from './exact-cache-repo.js';

const ORG_A = '11111111-1111-4111-8111-111111111111';
const ORG_B = '22222222-2222-4222-8222-222222222222';
const VK_A = '66666666-6666-4666-8666-666666666661';
const VK_B = '66666666-6666-4666-8666-666666666662';
const CACHE_SECRET = 'fixture-exact-cache-hmac-key-0123456789';

function currentUtcBillingPeriod(): string {
  const now = new Date();
  return `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, '0')}`;
}

describe('Phase 5.1 Exact Cache PG + Redis + Runtime Integration', () => {
  let cluster: DisposableCluster;
  let db: DisposableDatabase;
  let passwords: ReturnType<typeof createRolePasswords>;
  let ownerPool: pg.Pool;
  let appPool: pg.Pool;
  let redisCluster: DisposableRedisCluster;
  let redis: Redis;
  let serverCtx: RunningGatewayServerContext;
  let tokenA: string;
  let tokenB: string;
  let baseUrl: string;
  const billingPeriod = currentUtcBillingPeriod();

  beforeAll(async () => {
    cluster = await startDisposableCluster();
    passwords = createRolePasswords();
    db = await createDisposableDatabase(cluster, 'exact_cache_db_test');
    await bootstrapDatabase(db, passwords);

    const migrator = new pg.Pool({
      connectionString: roleConnectionString(
        db.url,
        'gateway_migrator',
        passwords.gateway_migrator,
      ),
    });
    try {
      await runMigrations(migrator);
    } finally {
      await migrator.end();
    }

    ownerPool = new pg.Pool({ connectionString: db.url });
    appPool = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_app', passwords.gateway_app),
    });

    redisCluster = await startDisposableRedis();
    redis = new Redis({
      host: redisCluster.host,
      port: redisCluster.port,
      username: redisCluster.appUsername,
      password: redisCluster.appPassword,
      lazyConnect: true,
    });
    await redis.connect();

    const keyA = generateKeyMaterial();
    const keyB = generateKeyMaterial();
    tokenA = keyA.rawKey;
    tokenB = keyB.rawKey;

    await ownerPool.query(
      `INSERT INTO public.organizations (id, name, monthly_budget_microdollars, kek_version, wrapped_dek, dek_iv, dek_auth_tag)
       VALUES
         ($1, 'Org A', 10000000, 1, decode('deadbeef', 'hex'), decode('000000000000000000000000', 'hex'), decode('00000000000000000000000000000000', 'hex')),
         ($2, 'Org B', 10000000, 1, decode('deadbeef', 'hex'), decode('000000000000000000000000', 'hex'), decode('00000000000000000000000000000000', 'hex'))`,
      [ORG_A, ORG_B],
    );
    await ownerPool.query(
      `INSERT INTO public.virtual_keys (
         id, org_id, name, key_prefix, key_hash, allowed_models,
         rpm_limit, tpm_limit, concurrent_stream_limit,
         exact_cache_enabled, semantic_cache_enabled, pii_redaction_enabled, store_payloads
       ) VALUES
         ($1, $2, 'Key A', $3, $4, $5, 60, 100000, 4, true, false, false, true),
         ($6, $7, 'Key B', $8, $9, $5, 60, 100000, 4, true, false, false, true)`,
      [
        VK_A,
        ORG_A,
        keyA.keyPrefix,
        keyA.keyHash,
        [MOCK_DETERMINISTIC_MODEL.modelId],
        VK_B,
        ORG_B,
        keyB.keyPrefix,
        keyB.keyHash,
      ],
    );

    const pgUrl = new URL(db.url);
    const baseEnv: Record<string, string> = {
      NODE_ENV: 'test',
      PORT: '39481',
      HOST: '127.0.0.1',
      POSTGRES_HOST: pgUrl.hostname,
      POSTGRES_PORT: pgUrl.port || '5432',
      POSTGRES_DB: pgUrl.pathname.slice(1),
      POSTGRES_USER: 'gateway_app',
      POSTGRES_PASSWORD: passwords.gateway_app,
      GATEWAY_STARTUP_PASSWORD: passwords.gateway_startup,
      REDIS_HOST: redisCluster.host,
      REDIS_PORT: String(redisCluster.port),
      REDIS_USER: redisCluster.appUsername,
      REDIS_PASSWORD: redisCluster.appPassword,
      REDIS_MAXMEMORY_POLICY: 'noeviction',
      REDIS_TLS: 'false',
      COOKIE_SECURE: 'false',
      TLS_VERIFY: 'true',
      MOCK_PROVIDER_ENABLED: 'true',
      DEMO_SEEDING_ENABLED: 'false',
      BROWSER_ORIGIN: 'http://127.0.0.1:3000',
    };

    // P5-F01: Fail-closed when EXACT_CACHE_HMAC_SECRET is missing with inference enabled
    await expect(startServer(baseEnv)).rejects.toMatchObject({
      name: StartupError.name,
      code: 'MISSING_EXACT_CACHE_SECRET',
    });

    serverCtx = await startServer({
      ...baseEnv,
      EXACT_CACHE_HMAC_SECRET: CACHE_SECRET,
    });
    const addr = serverCtx.app.server.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Expected TCP address from Fastify server');
    }
    baseUrl = `http://127.0.0.1:${addr.port}`;

    // Wait for GatewayRecovery's initial 1000ms check tick to mark admission ready
    const runId = await inspectRedisRunId(redis);
    await redis.mset({
      [GLOBAL_ADMISSION_GATE_KEY]: 'ready',
      [GLOBAL_ADMISSION_GENERATION_KEY]: `${runId}|${serverCtx.gatewayEpoch.toString()}`,
    });
    await new Promise((resolve) => setTimeout(resolve, 1150));
  }, 60_000);

  afterAll(async () => {
    await serverCtx?.stop().catch(() => {});
    await redis?.quit().catch(() => {});
    await redisCluster?.stop().catch(() => {});
    await appPool?.end().catch(() => {});
    await ownerPool?.end().catch(() => {});
    await db?.drop().catch(() => {});
    await cluster?.stop().catch(() => {});
  });

  beforeEach(async () => {
    await ownerPool.query('DELETE FROM public.provider_attempts');
    await ownerPool.query('DELETE FROM public.gateway_requests');
    await ownerPool.query('DELETE FROM public.exact_cache_entries');
    await ownerPool.query('DELETE FROM public.trace_payloads');
    await ownerPool.query(
      `UPDATE public.virtual_keys
       SET revoked_at = NULL,
           rpm_limit = 60,
           tpm_limit = 100000,
           exact_cache_enabled = true,
           store_payloads = true,
           pii_redaction_enabled = false,
           allowed_models = $1
       WHERE id IN ($2, $3)`,
      [[MOCK_DETERMINISTIC_MODEL.modelId], VK_A, VK_B],
    );

    const runId = await inspectRedisRunId(redis);
    const epoch = serverCtx.gatewayEpoch.toString();
    const globalGen = `${runId}|${epoch}`;

    await redis.del(
      `policy:ratelimit:rpm:${VK_A}`,
      `policy:ratelimit:tpm:${VK_A}`,
      `policy:ratelimit:rpm:${VK_B}`,
      `policy:ratelimit:tpm:${VK_B}`,
    );
    await redis.mset({
      [GLOBAL_ADMISSION_GATE_KEY]: 'ready',
      [GLOBAL_ADMISSION_GENERATION_KEY]: globalGen,
    });
  });

  it('P5-F01 + P5-F02: repeated eligible JSON and SSE requests produce real exact hits with zero attempts/reservations/cost', async () => {
    const prompt = 'Explain exact caching deterministically for user@example.com';
    const payload = {
      model: MOCK_DETERMINISTIC_MODEL.modelId,
      messages: [
        { role: 'system', content: 'Be concise.' },
        { role: 'user', content: prompt },
      ],
      temperature: 0,
      stream: false,
    };

    const res1 = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${tokenA}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(payload),
    });
    expect(res1.status).toBe(200);
    const body1 = (await res1.json()) as {
      choices: Array<{ message: { content: string }; finish_reason: string }>;
    };
    expect(body1.choices[0]?.message.content).toBe('Synthetic completion');
    expect(body1.choices[0]?.finish_reason).toBe('stop');

    // Verify pre-redaction prompt is never persisted in exact_cache_entries
    const cacheRows = await ownerPool.query<{
      provider: string;
      model: string;
      request_hmac: string;
      canonical_response: unknown;
    }>('SELECT provider, model, request_hmac, canonical_response FROM public.exact_cache_entries');
    expect(cacheRows.rows).toHaveLength(1);
    expect(cacheRows.rows[0]?.provider).toBe('mock');
    expect(JSON.stringify(cacheRows.rows[0])).not.toContain(prompt);
    expect(JSON.stringify(cacheRows.rows[0])).not.toContain('user@example.com');

    // Second request: identical JSON -> exact_hit
    const res2 = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${tokenA}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(payload),
    });
    expect(res2.status).toBe(200);
    const body2 = (await res2.json()) as {
      choices: Array<{ message: { content: string }; finish_reason: string }>;
    };
    expect(body2.choices[0]?.message.content).toBe('Synthetic completion');

    // Third request: SSE streaming -> exact_hit with proper finish_reason and [DONE]
    const res3 = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${tokenA}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ ...payload, stream: true }),
    });
    expect(res3.status).toBe(200);
    expect(res3.headers.get('content-type')).toMatch(/^text\/event-stream/);
    const sseText = await res3.text();
    expect(sseText).toContain('"content":"Synthetic completion"');
    expect(sseText).toContain('"finish_reason":"stop"');
    expect(sseText.trimEnd().endsWith('data: [DONE]')).toBe(true);

    // Check gateway_requests and provider_attempts in PostgreSQL
    const reqs = await ownerPool.query<{
      cache_status: string;
      attempt_count: number;
      status: string;
      billing_period: string;
    }>(
      'SELECT cache_status, attempt_count, status, billing_period FROM public.gateway_requests ORDER BY created_at ASC',
    );
    expect(reqs.rows).toEqual([
      {
        cache_status: 'miss',
        attempt_count: 1,
        status: 'completed',
        billing_period: billingPeriod,
      },
      {
        cache_status: 'exact_hit',
        attempt_count: 0,
        status: 'completed',
        billing_period: billingPeriod,
      },
      {
        cache_status: 'exact_hit',
        attempt_count: 0,
        status: 'completed',
        billing_period: billingPeriod,
      },
    ]);

    const attempts = await ownerPool.query('SELECT attempt_id FROM public.provider_attempts');
    expect(attempts.rows).toHaveLength(1);
  });

  it('P5-F02: enforces concurrent revocation, cache policy changes, and RPM limits before serving cache hits', async () => {
    const payload = {
      model: MOCK_DETERMINISTIC_MODEL.modelId,
      messages: [{ role: 'user', content: 'cacheable prompt' }],
      temperature: 0,
    };

    // Populate cache
    const seedRes = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokenA}`, 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    expect(seedRes.status).toBe(200);

    // 1. Concurrent cache policy change: disable exact_cache_enabled in PG
    await ownerPool.query(
      'UPDATE public.virtual_keys SET exact_cache_enabled = false WHERE id = $1',
      [VK_A],
    );
    const afterDisable = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokenA}`, 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    expect(afterDisable.status).toBe(200);
    const latestReq = await ownerPool.query<{ cache_status: string; attempt_count: number }>(
      'SELECT cache_status, attempt_count FROM public.gateway_requests ORDER BY created_at DESC LIMIT 1',
    );
    expect(latestReq.rows[0]).toEqual({ cache_status: 'bypass', attempt_count: 1 });

    // Re-enable exact cache, verify hit works, then test RPM limit enforcement
    await ownerPool.query(
      'UPDATE public.virtual_keys SET exact_cache_enabled = true, rpm_limit = 1 WHERE id = $1',
      [VK_A],
    );
    const hitRes = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokenA}`, 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    expect(hitRes.status).toBe(200);

    const rpmRejected = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokenA}`, 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    expect(rpmRejected.status).toBe(429);

    // 2. Concurrent revocation: restore RPM, revoke key in PG -> must reject 401
    await ownerPool.query(
      'UPDATE public.virtual_keys SET rpm_limit = 60, revoked_at = clock_timestamp() WHERE id = $1',
      [VK_A],
    );
    const revokedRes = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokenA}`, 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    expect(revokedRes.status).toBe(401);
  });

  it('P5-F03: enforces no-store, opt-out, policy invalidation, expiry, cross-tenant isolation, and storage bounds', async () => {
    const payload = {
      model: MOCK_DETERMINISTIC_MODEL.modelId,
      messages: [{ role: 'user', content: 'tenant isolation check' }],
      temperature: 0,
    };

    // 1. Cache-Control: no-store prevents write
    const noStoreRes = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${tokenA}`,
        'content-type': 'application/json',
        'cache-control': 'no-store',
      },
      body: JSON.stringify(payload),
    });
    expect(noStoreRes.status).toBe(200);
    expect((await ownerPool.query('SELECT id FROM public.exact_cache_entries')).rows).toHaveLength(
      0,
    );

    // 2. Normal eligible request populates cache for Org A
    const orgARes = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokenA}`, 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    expect(orgARes.status).toBe(200);
    expect((await ownerPool.query('SELECT id FROM public.exact_cache_entries')).rows).toHaveLength(
      1,
    );

    // 3. Cache-Control: no-store bypasses even when cached entry exists
    const noStoreBypass = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${tokenA}`,
        'content-type': 'application/json',
        'cache-control': 'no-store',
      },
      body: JSON.stringify(payload),
    });
    expect(noStoreBypass.status).toBe(200);
    const bypassRow = await ownerPool.query<{ cache_status: string; attempt_count: number }>(
      'SELECT cache_status, attempt_count FROM public.gateway_requests ORDER BY created_at DESC LIMIT 1',
    );
    expect(bypassRow.rows[0]).toEqual({ cache_status: 'bypass', attempt_count: 1 });

    // 4. Cross-tenant isolation: Org B with identical prompt must miss (and cannot read Org A's row via RLS)
    const orgBRes = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokenB}`, 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    expect(orgBRes.status).toBe(200);
    const orgBRow = await ownerPool.query<{ cache_status: string; attempt_count: number }>(
      'SELECT cache_status, attempt_count FROM public.gateway_requests WHERE org_id = $1',
      [ORG_B],
    );
    expect(orgBRow.rows[0]).toEqual({ cache_status: 'miss', attempt_count: 1 });

    // 5. Policy invalidation: turning on pii_redaction_enabled changes redaction config -> miss
    await ownerPool.query(
      'UPDATE public.virtual_keys SET pii_redaction_enabled = true WHERE id = $1',
      [VK_A],
    );
    const redactedRes = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokenA}`, 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    expect(redactedRes.status).toBe(200);
    const redactedRow = await ownerPool.query<{ cache_status: string }>(
      'SELECT cache_status FROM public.gateway_requests WHERE org_id = $1 ORDER BY created_at DESC LIMIT 1',
      [ORG_A],
    );
    expect(redactedRow.rows[0]?.cache_status).toBe('miss');

    // 6. Expiry: expiring Org A's entries prevents hit
    await ownerPool.query(
      "UPDATE public.exact_cache_entries SET expires_at = now() - interval '1 minute' WHERE org_id = $1",
      [ORG_A],
    );
    const expiredRes = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokenA}`, 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    expect(expiredRes.status).toBe(200);
    const expiredRow = await ownerPool.query<{ cache_status: string }>(
      'SELECT cache_status FROM public.gateway_requests WHERE org_id = $1 ORDER BY created_at DESC LIMIT 1',
      [ORG_A],
    );
    expect(expiredRow.rows[0]?.cache_status).toBe('miss');

    // 7. Storage bound enforcement in real PostgreSQL
    await ownerPool.query('DELETE FROM public.exact_cache_entries WHERE org_id = $1', [ORG_A]);
    const boundedRepo = new ExactCacheRepository(appPool, { maxEntriesPerOrg: 2 });
    await boundedRepo.upsert({
      orgId: ORG_A,
      requestHmac: 'hmac-1',
      provider: 'mock',
      model: MOCK_DETERMINISTIC_MODEL.modelId,
      contextVersion: 'v1',
      canonicalResponse: { model: MOCK_DETERMINISTIC_MODEL.modelId, text: '1' },
    });
    await boundedRepo.upsert({
      orgId: ORG_A,
      requestHmac: 'hmac-2',
      provider: 'mock',
      model: MOCK_DETERMINISTIC_MODEL.modelId,
      contextVersion: 'v1',
      canonicalResponse: { model: MOCK_DETERMINISTIC_MODEL.modelId, text: '2' },
    });
    await boundedRepo.upsert({
      orgId: ORG_A,
      requestHmac: 'hmac-3',
      provider: 'mock',
      model: MOCK_DETERMINISTIC_MODEL.modelId,
      contextVersion: 'v1',
      canonicalResponse: { model: MOCK_DETERMINISTIC_MODEL.modelId, text: '3' },
    });
    const boundedCount = await withTenant(appPool, ORG_A, async (client) => {
      const res = await client.query<{ cnt: number }>(
        'SELECT COUNT(*)::int AS cnt FROM exact_cache_entries WHERE org_id = $1',
        [ORG_A],
      );
      return res.rows[0]?.cnt ?? 0;
    });
    expect(boundedCount).toBe(2);
  });
});
