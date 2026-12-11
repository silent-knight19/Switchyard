import crypto from 'node:crypto';
import pg from 'pg';
import pino from 'pino';
import Redis from 'ioredis';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { MOCK_DETERMINISTIC_MODEL } from '@switchyard/shared';
import { buildApp, type AppInstance } from '../app.js';
import { hashPassword } from '../auth/password.js';
import { SessionService } from '../auth/session.js';
import {
  startDisposableRedis,
  type DisposableRedisCluster,
} from '../auth/test/disposable-redis.js';
import { loadConfig } from '../config/index.js';
import { runMigrations } from '../db/migrate.js';
import {
  bootstrapDatabase,
  createDisposableDatabase,
  createRolePasswords,
  roleConnectionString,
  startDisposableCluster,
  type DisposableCluster,
  type DisposableDatabase,
} from '../db/test/disposable-pg.js';
import { LifecycleCoordinator } from '../lifecycle/state.js';
import { SyntheticMockDispatcher } from '../providers/synthetic-mock.js';
import { mockResponseSource } from '../proxy/chat-transport.js';
import { GLOBAL_ADMISSION_GATE_KEY, GLOBAL_ADMISSION_GENERATION_KEY } from '../redis/keys.js';
import { inspectRedisRunId } from '../redis/safety.js';
import { AdmissionOrchestrator } from '../services/admission-orchestrator.js';
import type { PlaygroundRoutesOptions } from './playground.js';

const ORG_ID = '11111111-1111-4111-8111-111111111111';
const ADMIN_ID = 'aaaaaaaa-1111-4aaa-8aaa-aaaaaaaaaaaa';
const MEMBER_ID = 'aaaaaaaa-2222-4aaa-8aaa-aaaaaaaaaaaa';
const TRUSTED_ORIGIN = 'http://localhost:3001';

describe('P5-F07: Playground DB & Admission Integration Suite', () => {
  let cluster: DisposableCluster;
  let db: DisposableDatabase;
  let redisCluster: DisposableRedisCluster;
  const passwords = createRolePasswords();
  let adminClient: pg.Client;
  let appPool: pg.Pool;
  let redis: Redis;
  let app: AppInstance;
  let cookieName: string;
  const playgroundOptions: PlaygroundRoutesOptions = {};

  beforeAll(async () => {
    cluster = await startDisposableCluster();
    db = await createDisposableDatabase(cluster, 'playground_db_test');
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

    adminClient = new pg.Client({ connectionString: db.url });
    await adminClient.connect();

    const pwHash = await hashPassword('SwitchyardTest123!');
    await adminClient.query(
      `INSERT INTO public.organizations (id, name, monthly_budget_microdollars, kek_version, wrapped_dek, dek_iv, dek_auth_tag)
       VALUES ($1, 'Playground Org', 100000000, 1, '\\x01', '\\x02', '\\x03')`,
      [ORG_ID],
    );
    await adminClient.query(
      `INSERT INTO public.users (id, org_id, email_normalized, password_hash, role)
       VALUES
         ($1, $3, 'admin@playground.test', $4, 'admin'),
         ($2, $3, 'member@playground.test', $4, 'member')`,
      [ADMIN_ID, MEMBER_ID, ORG_ID, pwHash],
    );
    await adminClient.query(
      `INSERT INTO public.gateway_control (id, gateway_epoch, updated_at)
       VALUES (1, 1, clock_timestamp())
       ON CONFLICT (id) DO UPDATE SET gateway_epoch = 1, updated_at = clock_timestamp()`,
    );

    redisCluster = await startDisposableRedis();
    redis = new Redis({
      host: redisCluster.host,
      port: redisCluster.port,
      username: redisCluster.appUsername,
      password: redisCluster.appPassword,
      maxRetriesPerRequest: 1,
      enableReadyCheck: true,
      lazyConnect: true,
    });
    await redis.connect();
    const globalGen = `${await inspectRedisRunId(redis)}|1`;
    await redis.mset({
      [GLOBAL_ADMISSION_GATE_KEY]: 'ready',
      [GLOBAL_ADMISSION_GENERATION_KEY]: globalGen,
    });

    appPool = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_app', passwords.gateway_app),
    });

    const config = loadConfig({
      NODE_ENV: 'test',
      HOST: '127.0.0.1',
      PORT: '3000',
      BROWSER_ORIGIN: TRUSTED_ORIGIN,
      MOCK_PROVIDER_ENABLED: 'true',
      POSTGRES_HOST: '127.0.0.1',
      POSTGRES_PORT: '5432',
      POSTGRES_DB: 'switchyard',
      POSTGRES_USER: 'gateway_app',
      POSTGRES_PASSWORD: passwords.gateway_app,
      REDIS_HOST: '127.0.0.1',
      REDIS_PORT: '6379',
      COOKIE_SECURE: 'false',
    });

    const admission = new AdmissionOrchestrator(appPool, redis, new SyntheticMockDispatcher(), {
      gatewayInstanceId: crypto.randomUUID(),
      gatewayEpoch: 1n,
      fencing: {
        isFenced: () => false,
        getFencedReason: () => null,
        registerActiveStream: () => () => {},
      },
      concurrencyLimits: { global: 64, org: 16, provider: 64 },
    });

    playgroundOptions.admission = admission;
    playgroundOptions.open = mockResponseSource(new SyntheticMockDispatcher());

    app = await buildApp({
      postgres: {
        pool: appPool,
        checkReadiness: async () => ({ ok: true }),
        close: async () => {},
      },
      redis: {
        redis,
        checkReadiness: async () => ({ ok: true, policy: 'noeviction' }),
        verifyAclRestrictions: async () => ({ ok: true }),
        close: async () => {},
      },
      lifecycle: new LifecycleCoordinator(),
      logger: pino({ level: 'silent' }),
      config,
      playground: playgroundOptions,
    });

    const sessionService = new SessionService({
      pool: appPool,
      config,
      cookieOptions: { isProduction: false, secure: false },
    });
    cookieName = sessionService.getCookieName();
  }, 120000);

  afterAll(async () => {
    if (app) await app.close();
    if (appPool) await appPool.end();
    if (redis) redis.disconnect();
    if (redisCluster) await redisCluster.stop();
    if (adminClient) await adminClient.end();
    if (db) await db.drop();
    if (cluster) await cluster.stop();
  }, 60000);

  async function loginAs(email: string) {
    const res = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { origin: TRUSTED_ORIGIN },
      payload: { email, password: 'SwitchyardTest123!' },
    });
    expect(res.statusCode).toBe(200);
    const setCookie = res.headers['set-cookie'];
    const cookieStr = Array.isArray(setCookie) ? setCookie[0]! : String(setCookie);
    const cookiePair = cookieStr.split(';')[0]!;
    expect(cookiePair.startsWith(`${cookieName}=`)).toBe(true);
    const body = res.json() as { csrfToken: string };
    return { cookie: cookiePair, csrfToken: body.csrfToken };
  }

  it('enforces browser session + CSRF and rejects unauthenticated or virtual-key callers', async () => {
    const unauth = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      headers: { origin: TRUSTED_ORIGIN },
      payload: {
        model: MOCK_DETERMINISTIC_MODEL.modelId,
        messages: [{ role: 'user', content: 'hi' }],
      },
    });
    expect(unauth.statusCode).toBe(401);

    const vkCaller = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      headers: {
        origin: TRUSTED_ORIGIN,
        authorization: 'Bearer gw_live_testprefix1_secretvalue12345678901234567890123456',
      },
      payload: {
        model: MOCK_DETERMINISTIC_MODEL.modelId,
        messages: [{ role: 'user', content: 'hi' }],
      },
    });
    expect(vkCaller.statusCode).toBe(401);

    const member = await loginAs('member@playground.test');
    const noCsrf = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      headers: {
        origin: TRUSTED_ORIGIN,
        cookie: member.cookie,
      },
      payload: {
        model: MOCK_DETERMINISTIC_MODEL.modelId,
        messages: [{ role: 'user', content: 'hi' }],
      },
    });
    expect(noCsrf.statusCode).toBe(403);
  });

  it('runs durable non-streaming & streaming mock inference, revokes ephemeral key, and exposes traces', async () => {
    const member = await loginAs('member@playground.test');

    const nonStream = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      headers: {
        origin: TRUSTED_ORIGIN,
        cookie: member.cookie,
        'x-csrf-token': member.csrfToken,
      },
      payload: {
        model: MOCK_DETERMINISTIC_MODEL.modelId,
        messages: [{ role: 'user', content: 'hello playground' }],
        stream: false,
      },
    });

    expect(nonStream.statusCode).toBe(200);
    const body = nonStream.json() as {
      choices: Array<{ message: { content: string } }>;
      usage?: { prompt_tokens: number; completion_tokens: number };
    };
    expect(body.choices[0]?.message.content.length).toBeGreaterThan(0);
    const requestId = nonStream.headers['x-request-id'] as string;
    expect(requestId).toBeTruthy();
    expect(nonStream.headers['x-switchyard-provider']).toBe('mock');

    // Verify durable DB rows & ephemeral key revocation
    const reqRes = await adminClient.query<{
      status: string;
      virtual_key_id: string;
      final_provider: string;
      final_model: string;
    }>(
      'SELECT status, virtual_key_id, final_provider, final_model FROM public.gateway_requests WHERE request_id = $1',
      [requestId],
    );
    expect(reqRes.rows[0]?.status).toBe('completed');
    expect(reqRes.rows[0]?.final_provider).toBe('mock');
    expect(reqRes.rows[0]?.final_model).toBe(MOCK_DETERMINISTIC_MODEL.modelId);

    const vkRes = await adminClient.query<{ key_prefix: string; revoked_at: Date | null }>(
      'SELECT key_prefix, revoked_at FROM public.virtual_keys WHERE id = $1',
      [reqRes.rows[0]!.virtual_key_id],
    );
    expect(vkRes.rows[0]?.key_prefix).toMatch(/^pg_ephem_/);
    expect(vkRes.rows[0]?.revoked_at).not.toBeNull();

    const attRes = await adminClient.query<{ estimated_cost_microdollars: string }>(
      'SELECT estimated_cost_microdollars::text FROM public.provider_attempts WHERE request_id = $1',
      [requestId],
    );
    expect(BigInt(attRes.rows[0]!.estimated_cost_microdollars)).toBeGreaterThan(0n);

    // Trace visibility
    const traceRes = await app.inject({
      method: 'GET',
      url: `/api/observability/requests/${requestId}`,
      headers: { cookie: member.cookie },
    });
    expect(traceRes.statusCode).toBe(200);
    expect((traceRes.json() as { requestId: string }).requestId).toBe(requestId);

    // Admin virtual-keys list must hide internal pg_ephem_ keys
    const admin = await loginAs('admin@playground.test');
    const vkListRes = await app.inject({
      method: 'GET',
      url: '/api/keys',
      headers: { cookie: admin.cookie },
    });
    expect(vkListRes.statusCode).toBe(200);
    const items = (vkListRes.json() as { items: Array<{ keyPrefix: string }> }).items;
    expect(items.some((k) => k.keyPrefix.startsWith('pg_ephem_'))).toBe(false);

    // Streaming SSE
    const streamRes = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      headers: {
        origin: TRUSTED_ORIGIN,
        cookie: member.cookie,
        'x-csrf-token': member.csrfToken,
      },
      payload: {
        model: MOCK_DETERMINISTIC_MODEL.modelId,
        messages: [{ role: 'user', content: 'stream hello' }],
        stream: true,
      },
    });
    expect(streamRes.statusCode).toBe(200);
    expect(streamRes.headers['content-type']).toContain('text/event-stream');
    expect(streamRes.headers['cache-control']).toBe('no-store, no-transform');
    expect(streamRes.body).toContain('data: [DONE]');
  });

  it('enforces live budget updates and never returns empty HTTP 200 on upstream failure', async () => {
    const admin = await loginAs('admin@playground.test');
    const member = await loginAs('member@playground.test');

    // Failed upstream outcome must return 502, never empty HTTP 200
    const originalOpen = playgroundOptions.open!;
    playgroundOptions.open = async () => {
      throw new Error('simulated upstream failure');
    };
    try {
      const failRes = await app.inject({
        method: 'POST',
        url: '/api/playground/chat/completions',
        headers: {
          origin: TRUSTED_ORIGIN,
          cookie: member.cookie,
          'x-csrf-token': member.csrfToken,
        },
        payload: {
          model: MOCK_DETERMINISTIC_MODEL.modelId,
          messages: [{ role: 'user', content: 'fail please' }],
          stream: false,
        },
      });
      expect(failRes.statusCode).toBe(502);
    } finally {
      playgroundOptions.open = originalOpen;
    }

    // Set org budget to 0 -> playground returns 402 BUDGET_EXCEEDED
    const patchBudget = await app.inject({
      method: 'PATCH',
      url: '/api/org/settings',
      headers: {
        origin: TRUSTED_ORIGIN,
        cookie: admin.cookie,
        'x-csrf-token': admin.csrfToken,
      },
      payload: { monthlyBudgetMicrodollars: '0' },
    });
    expect(patchBudget.statusCode).toBe(200);

    const overBudget = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      headers: {
        origin: TRUSTED_ORIGIN,
        cookie: member.cookie,
        'x-csrf-token': member.csrfToken,
      },
      payload: {
        model: MOCK_DETERMINISTIC_MODEL.modelId,
        messages: [{ role: 'user', content: 'over budget' }],
        stream: false,
      },
    });
    expect(overBudget.statusCode).toBe(402);
    expect(overBudget.json()).toMatchObject({ error: 'BUDGET_EXCEEDED' });
  });
});
