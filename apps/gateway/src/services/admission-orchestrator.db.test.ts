import { ProviderCircuitBreaker } from '../providers/circuit-breaker.js';
import { resolve } from 'node:path';
import { request as httpRequest } from 'node:http';
import { loopbackMockResponseSource } from '../providers/loopback-mock.js';
import { installAuthorizationBoundary } from '../auth/authorization.js';
import { SessionService } from '../auth/session.js';
import { generateKeyMaterial } from '../auth/virtual-key.js';
import { VirtualKeyAuthenticatorService } from '../auth/virtual-key-authenticator.js';
import { VirtualKeyRateLimiter } from '../auth/virtual-key-rate-limiter.js';
import { persistAttemptAndAck } from '../worker/persistence-worker.js';
import { decodeCompletion } from '../worker/orphan-sweeper.js';
import fastify from 'fastify';
import { registerPrivateChatRoute } from '../proxy/chat-transport.js';
import { MAX_JSON_REPLY_BYTES } from '../proxy/response-transport.js';
import crypto from 'node:crypto';
import Redis from 'ioredis';
import { MOCK_DETERMINISTIC_MODEL, MOCK_FALLBACK_MODEL } from '@switchyard/shared';
import {
  startDisposableRedis,
  type DisposableRedisCluster,
} from '../auth/test/disposable-redis.js';
import { inspectRedisRunId } from '../redis/safety.js';
import { AttemptDeadlineElapsedError } from '../lifecycle/heartbeat-fencing.js';
import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  finalizeLogicalRequest,
  LogicalRequestTerminalConflictError,
} from '../db/logical-requests.js';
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
import { createDispatchSpy } from '../providers/contracts.js';
import { SyntheticMockDispatcher } from '../providers/synthetic-mock.js';
import {
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
} from '../redis/keys.js';
import {
  AdmissionOrchestrator,
  AdmissionRejectedError,
  AmbiguousAdmissionCommitError,
  GatewayAttemptFinalizer,
} from './admission-orchestrator.js';

const ORG_A = '11111111-1111-4111-8111-111111111111';
const VK_A = '66666666-6666-4666-8666-666666666667';
const VK_REVOKED = '66666666-6666-4666-8666-666666666668';
const GATEWAY_INSTANCE_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

function currentUtcBillingPeriod(): string {
  const now = new Date();
  const year = now.getUTCFullYear();
  const month = String(now.getUTCMonth() + 1).padStart(2, '0');
  return `${year}-${month}`;
}

describe('SW-2.6 AdmissionOrchestrator PG + Redis integration', () => {
  let cluster: DisposableCluster;
  let db: DisposableDatabase;
  let appPool: pg.Pool;
  let ownerPool: pg.Pool;
  let workerPool: pg.Pool;
  let redis: Redis;
  let redisCluster: DisposableRedisCluster;
  let globalGen: string;
  let fenced = false;
  const orgGen = `gen-org-${crypto.randomUUID()}`;
  const billingPeriod = currentUtcBillingPeriod();

  beforeAll(async () => {
    cluster = await startDisposableCluster();
    const passwords = createRolePasswords();
    db = await createDisposableDatabase(cluster, 'admission_orchestrator_test');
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

    workerPool = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_worker', passwords.gateway_worker),
    });

    // Seed gateway_control, org, active virtual key, and revoked virtual key
    await ownerPool.query(
      `INSERT INTO public.gateway_control (id, gateway_epoch, updated_at)
       VALUES (1, 1, clock_timestamp())
       ON CONFLICT (id) DO UPDATE SET gateway_epoch = 1, updated_at = clock_timestamp()`,
    );
    await ownerPool.query(
      `INSERT INTO public.organizations (id, name, monthly_budget_microdollars, kek_version, wrapped_dek, dek_iv, dek_auth_tag)
       VALUES ($1, 'Org A', 10000, 1, decode('deadbeef', 'hex'), decode('000000000000000000000000', 'hex'), decode('00000000000000000000000000000000', 'hex'))
       ON CONFLICT (id) DO NOTHING`,
      [ORG_A],
    );
    await ownerPool.query(
      `INSERT INTO public.virtual_keys (id, org_id, name, key_prefix, key_hash, allowed_models, rpm_limit, tpm_limit, concurrent_stream_limit, revoked_at)
       VALUES
         ($1, $2, 'Active Key', 'sk-active', 'hash-active', '{}', 60, 100000, 10, NULL),
         ($3, $2, 'Revoked Key', 'sk-revoked', 'hash-revoked', '{}', 60, 100000, 10, clock_timestamp())
       ON CONFLICT (id) DO NOTHING`,
      [VK_A, ORG_A, VK_REVOKED],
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
    globalGen = `${await inspectRedisRunId(redis)}|1`;
  });

  beforeEach(async () => {
    fenced = false;
    await ownerPool.query('UPDATE public.gateway_control SET gateway_epoch = 1 WHERE id = 1');
    await ownerPool.query(
      'UPDATE public.organizations SET monthly_budget_microdollars = 10000 WHERE id = $1',
      [ORG_A],
    );
    // Hydrate Redis admission gates & generations for ORG_A
    const orgCtrl = orgPeriodControlKeys(ORG_A, billingPeriod);
    const orgGenKeys = orgPeriodGenerationKeys(ORG_A, billingPeriod, orgGen);

    await redis.del(
      `provider-circuit:${ORG_A}:mock`,
      `provider-circuit:${ORG_A}:mock:probe`,
      GLOBAL_ADMISSION_GATE_KEY,
      GLOBAL_ADMISSION_GENERATION_KEY,
      orgCtrl.budgetGate,
      orgCtrl.activeGeneration,
      orgGenKeys.settledSpend,
      orgGenKeys.resTotal,
      orgGenKeys.resExp,
      orgGenKeys.resAmt,
      orgGenKeys.resOwner,
      orgGenKeys.attemptState,
      orgGenKeys.pendingSettle,
      orgGenKeys.pendingTotal,
    );

    await redis.mset({
      [GLOBAL_ADMISSION_GATE_KEY]: 'ready',
      [GLOBAL_ADMISSION_GENERATION_KEY]: globalGen,
      [orgCtrl.budgetGate]: 'ready',
      [orgCtrl.activeGeneration]: orgGen,
      [orgGenKeys.settledSpend]: '0',
      [orgGenKeys.resTotal]: '0',
      [orgGenKeys.expiredHoldTotal]: '0',
      [orgGenKeys.pendingTotal]: '0',
    });
  });

  afterAll(async () => {
    redis?.disconnect();
    await redisCluster?.stop();
    await appPool?.end();
    await workerPool?.end();
    await ownerPool?.end();
    if (db) {
      await db.drop();
    }
    if (cluster) {
      await cluster.stop();
    }
  });

  function makeOrchestrator(
    dispatcher: ConstructorParameters<typeof AdmissionOrchestrator>[2],
    pool = appPool,
    mockFallbackEnabled = false,
  ) {
    return new AdmissionOrchestrator(pool, redis, dispatcher, {
      gatewayInstanceId: GATEWAY_INSTANCE_ID,
      gatewayEpoch: 1n,
      fencing: {
        isFenced: () => fenced,
        getFencedReason: () => (fenced ? 'fixture fence' : null),
        registerActiveStream: () => () => {},
      },
      mockFallbackEnabled,
      concurrencyLimits: { global: 20, org: 10, provider: 10 },
    });
  }

  function baseInput(
    overrides: Partial<Parameters<AdmissionOrchestrator['admitAndDispatch']>[0]> = {},
  ) {
    const rawBody = {
      model: MOCK_DETERMINISTIC_MODEL.modelId,
      messages: [{ role: 'user', content: 'Hello Switchyard' }],
    };
    const now = Date.now();
    return {
      principal: {
        type: 'virtual_key' as const,
        orgId: ORG_A,
        keyId: VK_A,
        keyPolicy: {
          allowedModels: [MOCK_DETERMINISTIC_MODEL.modelId],
          rpmLimit: 60,
          tpmLimit: 100_000,
          concurrentStreamLimit: 10,
          exactCacheEnabled: false,
          semanticCacheEnabled: false,
          piiRedactionEnabled: false,
          storePayloads: false,
        },
      },
      rawBody,
      rawBodyBytes: Buffer.byteLength(JSON.stringify(rawBody)),
      leaseTtlMs: 30_000,
      deadlineAt: new Date(now + 20_000),
      hardDeadlineAt: new Date(now + 15_000),
      ...overrides,
    };
  }

  it('1. Happy path: admits, reserves in Redis, inserts reserved attempt, dispatches once, stages completion in Redis and finalizes the logical request', async () => {
    const mock = new SyntheticMockDispatcher({
      actualCostMicrodollars: 450n,
      tokensIn: 10,
      tokensOut: 20,
    });
    const spy = createDispatchSpy({
      async dispatch(request) {
        const { rows } = await ownerPool.query<{ status: string }>(
          'SELECT status FROM public.provider_attempts WHERE attempt_id = $1',
          [request.attemptId],
        );
        if (rows[0]?.status !== 'reserved') throw new Error('Reserved attempt is not durable');
        return mock.dispatch(request);
      },
    });
    const orchestrator = makeOrchestrator(spy);

    const res = await orchestrator.admitAndDispatch(baseInput());

    expect(spy.calls).toHaveLength(1);
    expect(res.logicalRequest.status).toBe('completed');
    expect(res.logicalRequest.attemptCount).toBe(1);
    expect(res.logicalRequest.finalProvider).toBe(MOCK_DETERMINISTIC_MODEL.provider);
    expect(res.logicalRequest.finalModel).toBe(MOCK_DETERMINISTIC_MODEL.modelId);
    expect(res.attemptResult.outcome).toBe('completed');

    const attemptRow = await withTenant(appPool, ORG_A, async (client) => {
      const r = await client.query<{
        status: string;
        cost_status: string;
        actual_cost_microdollars: string;
      }>(
        `SELECT status, cost_status, actual_cost_microdollars::text
         FROM public.provider_attempts
         WHERE attempt_id = $1`,
        [res.attemptId],
      );
      return r.rows[0];
    });

    expect(attemptRow).toEqual({
      status: 'reserved',
      cost_status: 'estimated',
      actual_cost_microdollars: null,
    });

    const orgGenKeys = orgPeriodGenerationKeys(ORG_A, billingPeriod, orgGen);
    const attemptState = await redis.hget(orgGenKeys.attemptState, res.attemptId);
    expect(attemptState).toBe('PENDING_SETTLE');
    expect(JSON.parse((await redis.hget(orgGenKeys.pendingSettle, res.attemptId))!)).toMatchObject({
      ledgerOutcome: 'completed',
      actualCost: '450',
    });
  });

  it('2. Budget rejection: Redis REJECTED_BUDGET prevents PG attempt insert and dispatches zero times', async () => {
    const spy = createDispatchSpy(new SyntheticMockDispatcher());
    const orchestrator = makeOrchestrator(spy);

    await ownerPool.query(
      'UPDATE public.organizations SET monthly_budget_microdollars = 1 WHERE id = $1',
      [ORG_A],
    );
    await expect(orchestrator.admitAndDispatch(baseInput())).rejects.toMatchObject({
      code: 'BUDGET_EXCEEDED',
    });

    expect(spy.calls).toHaveLength(0);
  });

  it('3. Revoked virtual key & epoch mismatch: PG rolls back, Redis reservation is narrowly cancelled, zero dispatches', async () => {
    const spy = createDispatchSpy(new SyntheticMockDispatcher());
    const orchestrator = makeOrchestrator(spy);

    // 3a. Revoked virtual key
    let rejectedKeyErr: unknown;
    try {
      await orchestrator.admitAndDispatch(
        baseInput({ principal: { ...baseInput().principal, keyId: VK_REVOKED } }),
      );
    } catch (err) {
      rejectedKeyErr = err;
    }
    expect(rejectedKeyErr).toBeInstanceOf(AdmissionRejectedError);
    expect((rejectedKeyErr as AdmissionRejectedError).code).toBe('KEY_REVOKED');
    expect(spy.calls).toHaveLength(0);

    const orgGenKeys = orgPeriodGenerationKeys(ORG_A, billingPeriod, orgGen);
    const revokedAttemptId = (rejectedKeyErr as AdmissionRejectedError).attemptId!;
    expect(await redis.hget(orgGenKeys.attemptState, revokedAttemptId)).toBe('CANCELLED');

    // 3b. Epoch mismatch between recorded process authority and PostgreSQL.
    await ownerPool.query('UPDATE public.gateway_control SET gateway_epoch = 2 WHERE id = 1');
    let rejectedEpochErr: unknown;
    try {
      await orchestrator.admitAndDispatch(baseInput());
    } catch (err) {
      rejectedEpochErr = err;
    }
    expect(rejectedEpochErr).toBeInstanceOf(AdmissionRejectedError);
    expect((rejectedEpochErr as AdmissionRejectedError).code).toBe('GATEWAY_FENCED');
    expect(spy.calls).toHaveLength(0);

    const epochAttemptId = (rejectedEpochErr as AdmissionRejectedError).attemptId!;
    expect(await redis.hget(orgGenKeys.attemptState, epochAttemptId)).toBe('CANCELLED');
  });

  it('4. Ambiguous PG commit: preserves Redis hold (RESERVED_ACTIVE) and does NOT dispatch', async () => {
    const spy = createDispatchSpy(new SyntheticMockDispatcher());
    const pool = new Proxy(appPool, {
      get(target, property, receiver) {
        if (property !== 'connect') return Reflect.get(target, property, receiver);
        return async () => {
          const client = await target.connect();
          const query = client.query.bind(client);
          const release = client.release.bind(client);
          let inserted = false;
          client.query = (async (statement: string | pg.QueryConfig, values?: unknown[]) => {
            const result =
              typeof statement === 'string'
                ? await query(statement, values)
                : await query(statement);
            const sql = typeof statement === 'string' ? statement : statement.text;
            if (sql.includes('INSERT INTO public.provider_attempts')) inserted = true;
            if (inserted && sql === 'COMMIT') throw new Error('Simulated lost COMMIT response');
            return result;
          }) as typeof client.query;
          client.release = (error) => {
            client.query = query;
            client.release = release;
            release(error);
          };
          return client;
        };
      },
    });
    const orchestrator = makeOrchestrator(spy, pool);

    let ambiguousErr: unknown;
    try {
      await orchestrator.admitAndDispatch(baseInput());
    } catch (err) {
      ambiguousErr = err;
    }

    expect(ambiguousErr).toBeInstanceOf(AmbiguousAdmissionCommitError);
    expect(spy.calls).toHaveLength(0);

    const err = ambiguousErr as AmbiguousAdmissionCommitError;
    const orgGenKeys = orgPeriodGenerationKeys(ORG_A, billingPeriod, orgGen);
    expect(await redis.hget(orgGenKeys.attemptState, err.attemptId)).toBe('RESERVED_ACTIVE');
    const { rows } = await ownerPool.query<{ status: string }>(
      'SELECT status FROM public.provider_attempts WHERE attempt_id = $1',
      [err.attemptId],
    );
    expect(rows).toEqual([{ status: 'reserved' }]);
  });

  it('rejects an expired deadline, client abort or process fence before dispatch', async () => {
    const spy = createDispatchSpy(new SyntheticMockDispatcher());
    const orchestrator = makeOrchestrator(spy);
    await expect(
      orchestrator.admitAndDispatch(
        baseInput({
          hardDeadlineAt: new Date(Date.now() - 1000),
        }),
      ),
    ).rejects.toThrow(AttemptDeadlineElapsedError);
    const controller = new AbortController();
    controller.abort();
    await expect(
      orchestrator.admitAndDispatch(baseInput({ signal: controller.signal })),
    ).rejects.toMatchObject({
      name: 'AbortError',
    });
    fenced = true;
    await expect(orchestrator.admitAndDispatch(baseInput())).rejects.toThrow('Gateway is fenced');
    expect(spy.calls).toHaveLength(0);
  });

  it.each([false, true])(
    'redacts before dispatch and honors trace opt-in (%s)',
    async (storePayloads) => {
      const input = baseInput();
      const source = 'Contact example@switchyard.test';
      const mock = new SyntheticMockDispatcher();
      const spy = createDispatchSpy({
        async dispatch(request) {
          expect(request.payload?.messages[0]?.content).toBe('Contact ***********************');
          expect(Boolean(request.captureResponseText)).toBe(storePayloads);
          request.captureResponseText?.('example@');
          request.captureResponseText?.('switchyard.test');
          return mock.dispatch(request);
        },
      });
      const result = await makeOrchestrator(spy).admitAndDispatch({
        ...input,
        rawBody: {
          model: MOCK_DETERMINISTIC_MODEL.modelId,
          messages: [{ role: 'user', content: source }],
          pii_redaction: false,
        },
        principal: {
          ...input.principal,
          keyPolicy: { ...input.principal.keyPolicy, piiRedactionEnabled: true, storePayloads },
        },
      });
      expect(result.attemptResult.outcome).toBe('completed');
      expect(result.logicalRequest.piiRedactedCount).toBe(1);
      expect(spy.calls).toHaveLength(1);
      const { rows } = await ownerPool.query(
        `SELECT request_body, response_text, truncated,
         expires_at BETWEEN clock_timestamp() + interval '167 hours'
                         AND clock_timestamp() + interval '168 hours' AS retained
       FROM public.trace_payloads WHERE request_id = $1`,
        [result.requestId],
      );
      if (storePayloads) {
        expect(rows).toHaveLength(1);
        expect(rows[0]).toMatchObject({
          response_text: '***********************',
          truncated: false,
          retained: true,
        });
        expect(JSON.stringify(rows)).not.toContain('switchyard.test');
      } else {
        expect(rows).toEqual([]);
      }
    },
  );

  it('6. Duplicate attempt finalization is idempotent & logical request terminal conflict throws', async () => {
    const spy = createDispatchSpy(new SyntheticMockDispatcher());
    const orchestrator = makeOrchestrator(spy);

    const res = await orchestrator.admitAndDispatch(baseInput());

    // Duplicate attempt finalization should be a safe no-op
    const finalizer = new GatewayAttemptFinalizer(appPool, redis, {
      orgGeneration: orgGen,
      globalGeneration: globalGen,
    });
    await expect(
      finalizer.finalizeAttempt(
        {
          attemptId: res.attemptId,
          orgId: ORG_A,
          owner: 'gateway_runtime',
          gatewayInstanceId: GATEWAY_INSTANCE_ID,
          gatewayEpoch: 1n,
        },
        {
          outcome: 'pre_token_error',
          httpStatus: 502,
          tokensIn: 0,
          tokensOut: 0,
          durationMs: 1,
          actualCostMicrodollars: 0n,
          errorCode: 'DUPLICATE_SHOULD_NOOP',
        },
      ),
    ).resolves.toBeUndefined();

    // Conflicting logical request terminal status throws LogicalRequestTerminalConflictError
    await expect(
      finalizeLogicalRequest(appPool, {
        requestId: res.requestId,
        orgId: ORG_A,
        status: 'failed',
        errorCode: 'CONFLICT',
      }),
    ).rejects.toThrowError(LogicalRequestTerminalConflictError);
  });

  it('aborts an oversized provider reply and stages estimated settlement', async () => {
    const source = new SyntheticMockDispatcher();
    const app = fastify();
    const input = baseInput();
    app.addHook('onRequest', async (request) => {
      request.principal = input.principal;
    });
    let attemptId: string | undefined;
    let signal: AbortSignal | undefined;
    registerPrivateChatRoute(
      app,
      makeOrchestrator(source),
      async (request) => {
        attemptId = request.attemptId;
        signal = request.signal;
        return {
          attempt: await source.dispatch(request),
          contentType: 'application/json',
          bytes: (async function* () {
            yield new Uint8Array(MAX_JSON_REPLY_BYTES + 1);
          })(),
        };
      },
      'http://127.0.0.1:3000',
    );
    try {
      const response = await app.inject({
        method: 'POST',
        url: '/v1/chat/completions',
        payload: input.rawBody as Record<string, unknown>,
      });
      expect(response.statusCode).toBe(502);
      expect(signal?.aborted).toBe(true);
      const keys = orgPeriodGenerationKeys(ORG_A, billingPeriod, orgGen);
      const pending = await redis.hget(keys.pendingSettle, attemptId!);
      const { rows } = await ownerPool.query<{ estimate: string }>(
        'SELECT estimated_cost_microdollars::text AS estimate FROM public.provider_attempts WHERE attempt_id = $1',
        [attemptId],
      );
      const metadata: unknown = JSON.parse(pending!);
      expect(metadata).toMatchObject({
        ledgerOutcome: 'pre_token_error',
        effectiveCost: rows[0]?.estimate,
      });
      expect(metadata).not.toHaveProperty('actualCost');
    } finally {
      await app.close();
    }
  });

  it.each([false, true])(
    'reserves fallback independently and enforces the remaining budget (%s)',
    async (deny) => {
      const initial = baseInput();
      const input = {
        ...initial,
        principal: {
          ...initial.principal,
          keyPolicy: {
            ...initial.principal.keyPolicy,
            allowedModels: [MOCK_DETERMINISTIC_MODEL.modelId, MOCK_FALLBACK_MODEL.modelId],
          },
        },
      };
      const primary = new SyntheticMockDispatcher({ defaultScenario: 'timeout' });
      const fallback = new SyntheticMockDispatcher({ actualCostMicrodollars: 250n });
      let primarySignal: AbortSignal | undefined;
      const spy = createDispatchSpy({
        async dispatch(request) {
          if (request.model === MOCK_DETERMINISTIC_MODEL.modelId) {
            primarySignal = request.signal;
            if (deny) {
              const keys = orgPeriodGenerationKeys(ORG_A, billingPeriod, orgGen);
              // Simulate settled spend rising after the primary reserves.
              await redis.set(keys.settledSpend, '9400');
            }
            return {
              ...(await primary.dispatch(request)),
              actualCostMicrodollars: null,
              tokensOut: null,
            };
          }
          expect(primarySignal?.aborted).toBe(true);
          const { rows } = await ownerPool.query(
            'SELECT status, attempt_number FROM public.provider_attempts WHERE attempt_id = $1',
            [request.attemptId],
          );
          expect(rows).toEqual([{ status: 'reserved', attempt_number: 2 }]);
          return fallback.dispatch(request);
        },
      });
      const orchestrator = makeOrchestrator(spy, appPool, true);
      if (deny) {
        await expect(orchestrator.admitAndDispatch(input)).rejects.toMatchObject({
          code: 'BUDGET_EXCEEDED',
        });
        expect(spy.calls).toHaveLength(1);
      } else {
        const result = await orchestrator.admitAndDispatch(input);
        expect(result.logicalRequest).toMatchObject({
          attemptCount: 2,
          finalModel: MOCK_FALLBACK_MODEL.modelId,
        });
        expect(spy.calls).toHaveLength(2);
      }
      const { requestId, attemptId } = spy.calls[0]!.request;
      const keys = orgPeriodGenerationKeys(ORG_A, billingPeriod, orgGen);
      const primaryPending = decodeCompletion((await redis.hget(keys.pendingSettle, attemptId))!);
      expect(primaryPending?.ledgerOutcome).toBe('pre_token_timeout');
      expect(primaryPending?.actualCost).toBeUndefined();
      const { rows } = await ownerPool.query(
        'SELECT attempt_number FROM public.provider_attempts WHERE request_id = $1 ORDER BY attempt_number',
        [requestId],
      );
      expect(rows).toEqual(
        deny ? [{ attempt_number: 1 }] : [{ attempt_number: 1 }, { attempt_number: 2 }],
      );
      let expectedSpend = deny ? 9400n : 0n;
      for (const { request } of spy.calls) {
        const pending = decodeCompletion(
          (await redis.hget(keys.pendingSettle, request.attemptId))!,
        );
        expect(pending).toBeDefined();
        if (!pending) throw new Error('Missing pending completion');
        const payload = {
          attemptId: request.attemptId,
          requestId,
          orgId: ORG_A,
          billingPeriod,
          outcome: pending.ledgerOutcome,
          tokensIn: pending.inputTokens ?? null,
          tokensOut: pending.outputTokens ?? null,
          durationMs: pending.durationMs ?? null,
          httpStatus: pending.httpStatus ?? null,
          actualCostMicrodollars: pending.actualCost ?? null,
          costStatus:
            pending.actualCost === undefined ? ('estimated' as const) : ('confirmed' as const),
        };
        const options = { pgPool: workerPool, redis };
        const settled = await persistAttemptAndAck(payload, options);
        expect(settled.status).toBe('acked');
        expect((await persistAttemptAndAck(payload, options)).status).toBe('already_acked');
        expectedSpend += BigInt(settled.effectiveCostMicrodollars);
      }
      expect(await redis.get(keys.settledSpend)).toBe(expectedSpend.toString());
      expect(await redis.get(keys.pendingTotal)).toBe('0');
      const settled = await withTenant(appPool, ORG_A, (client) =>
        client.query(
          'SELECT status, cost_status FROM public.provider_attempts WHERE request_id = $1 ORDER BY attempt_number',
          [requestId],
        ),
      );
      expect(settled.rows).toEqual([
        { status: 'settled', cost_status: 'estimated' },
        ...(deny ? [] : [{ status: 'settled', cost_status: 'confirmed' }]),
      ]);
    },
  );

  it('retains estimated cost and skips a compatible fallback after content', async () => {
    const initial = baseInput();
    const mock = new SyntheticMockDispatcher();
    const spy = createDispatchSpy({
      async dispatch(request) {
        return {
          ...(await mock.dispatch(request)),
          outcome: 'mid_stream_error',
          retryableUpstream: true,
          actualCostMicrodollars: null,
          tokensOut: null,
        };
      },
    });
    const result = await makeOrchestrator(spy, appPool, true).admitAndDispatch({
      ...initial,
      principal: {
        ...initial.principal,
        keyPolicy: {
          ...initial.principal.keyPolicy,
          allowedModels: [MOCK_DETERMINISTIC_MODEL.modelId, MOCK_FALLBACK_MODEL.modelId],
        },
      },
    });
    expect(spy.calls).toHaveLength(1);
    expect(result.logicalRequest).toMatchObject({ attemptCount: 1, status: 'failed' });
    const keys = orgPeriodGenerationKeys(ORG_A, billingPeriod, orgGen);
    expect(
      decodeCompletion((await redis.hget(keys.pendingSettle, result.attemptId))!),
    ).toMatchObject({
      ledgerOutcome: 'mid_stream_error',
    });
  });

  it('handles half-open probe races and Retry-After without tripping on caller errors', async () => {
    const primary = new SyntheticMockDispatcher({ defaultScenario: 'timeout' });
    const now = new Date();
    const attempt = await primary.dispatch({
      attemptId: 'fixture',
      orgId: ORG_A,
      requestId: 'fixture',
      provider: 'mock',
      model: MOCK_DETERMINISTIC_MODEL.modelId,
      hardDeadlineAt: new Date(now.getTime() + 1000),
    });
    const breaker = new ProviderCircuitBreaker(redis);
    const recordCallerError = await breaker.acquire(ORG_A, 'mock');
    await recordCallerError({
      ...attempt,
      outcome: 'pre_token_error',
      httpStatus: 400,
      retryableUpstream: false,
    });
    const record429 = await breaker.acquire(ORG_A, 'mock');
    await record429({
      ...attempt,
      outcome: 'pre_token_error',
      httpStatus: 429,
      retryAfterMs: 60_000,
    });
    const key = `provider-circuit:${ORG_A}:mock`;
    expect(Number(await redis.hget(key, 'openUntil'))).toBeGreaterThan(now.getTime() + 59_000);
    await expect(breaker.acquire(ORG_A, 'mock')).rejects.toMatchObject({
      code: 'PROVIDER_CIRCUIT_OPEN',
    });
    await breaker.acquire('fixture-other-tenant', 'mock');
    await redis.hset(key, 'openUntil', '1');
    const results = await Promise.allSettled([
      breaker.acquire(ORG_A, 'mock'),
      breaker.acquire(ORG_A, 'mock'),
    ]);
    expect(results.filter((entry) => entry.status === 'rejected')).toHaveLength(1);
    const probe = results.find((entry) => entry.status === 'fulfilled');
    expect(probe?.status).toBe('fulfilled');
    await probe?.value({ ...attempt, outcome: 'completed' });
    expect(await redis.exists(key)).toBe(0);
  });

  it('authenticates a real key, settles both HTTP modes once, and denies budget, rate and revoked keys', async () => {
    const source = new SyntheticMockDispatcher();
    const orchestrator = makeOrchestrator(source);
    const app = fastify();
    const origin = 'http://127.0.0.1:3000';
    const sessionService = new SessionService({
      pool: appPool,
      environment: 'test',
      cookieOptions: { secure: false, isProduction: false },
    });
    installAuthorizationBoundary(app, {
      sessionService,
      trustedOrigin: origin,
      virtualKeyAuthenticator: new VirtualKeyAuthenticatorService({
        pool: appPool,
        rateLimiter: new VirtualKeyRateLimiter(redis),
      }),
    });

    const mintKey = async (rpm: number) => {
      const material = generateKeyMaterial();
      await ownerPool.query(
        `INSERT INTO public.virtual_keys
          (id, org_id, name, key_prefix, key_hash, allowed_models, rpm_limit, tpm_limit,
           concurrent_stream_limit, pii_redaction_enabled, store_payloads)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 100000, 1, true, false)`,
        [
          material.id,
          ORG_A,
          material.id,
          material.keyPrefix,
          material.keyHash,
          [MOCK_DETERMINISTIC_MODEL.modelId],
          rpm,
        ],
      );
      return material;
    };

    const request = (rawKey: string, stream = false) =>
      app.inject({
        method: 'POST',
        url: '/v1/chat/completions',
        headers: { authorization: `Bearer ${rawKey}` },
        payload: {
          model: MOCK_DETERMINISTIC_MODEL.modelId,
          messages: [{ role: 'user', content: 'Synthetic fixture' }],
          stream,
        },
      });
    const sourcePath = resolve(process.cwd(), '../mock-upstream/src/server.ts');
    const { createMockServer } = (await import(sourcePath)) as {
      createMockServer: (options: { port: number; host: string }) => Promise<{
        getPort(): number;
        stop(): Promise<void>;
        setActiveFixture(fixtureId: string): void;
        getObservations(): { outcome: string }[];
      }>;
    };
    const upstream = await createMockServer({ port: 0, host: '127.0.0.1' });
    const mockOpen = loopbackMockResponseSource(upstream.getPort());
    const attempts: { attemptId: string; requestId: string }[] = [];
    registerPrivateChatRoute(
      app,
      orchestrator,
      async (dispatch, stream) => {
        await withTenant(appPool, ORG_A, async (client) => {
          const { rows } = await client.query<{ status: string }>(
            'SELECT status FROM public.provider_attempts WHERE attempt_id = $1',
            [dispatch.attemptId],
          );
          if (rows[0]?.status !== 'reserved') throw new Error('Missing durable reservation');
        });
        attempts.push(dispatch);
        return mockOpen(dispatch, stream);
      },
      origin,
    );
    try {
      const active = await mintKey(60);
      const keys = orgPeriodGenerationKeys(ORG_A, billingPeriod, orgGen);
      for (const stream of [true, false]) {
        const response = await request(active.rawKey, stream);
        expect(response.statusCode).toBe(200);
        expect(response.headers['cache-control']).toBe('no-store');
        expect(response.body).toContain(stream ? 'world' : 'Deterministic mock response.');
        if (stream) expect(response.body).toContain('data: [DONE]');
        const { attemptId, requestId } = attempts.at(-1)!;
        const metadata = decodeCompletion((await redis.hget(keys.pendingSettle, attemptId))!);
        expect(metadata?.ledgerOutcome).toBe('completed');
        const job = {
          attemptId,
          requestId,
          billingPeriod,
          orgId: ORG_A,
          outcome: 'completed' as const,
          tokensIn: metadata?.inputTokens ?? null,
          tokensOut: metadata?.outputTokens ?? null,
          durationMs: metadata?.durationMs ?? null,
          httpStatus: metadata?.httpStatus ?? null,
          actualCostMicrodollars: metadata?.actualCost ?? null,
          costStatus: 'confirmed' as const,
        };
        const connections = { pgPool: workerPool, redis };
        if (stream) {
          await redis.del(GLOBAL_ADMISSION_GENERATION_KEY);
          await expect(persistAttemptAndAck(job, connections)).rejects.toThrow(
            'Redis generation missing',
          );
          expect(await redis.hget(keys.attemptState, attemptId)).toBe('PENDING_SETTLE');
          await redis.set(GLOBAL_ADMISSION_GENERATION_KEY, globalGen);
        }
        const settled = await persistAttemptAndAck(job, connections);
        expect(settled).toMatchObject({
          status: 'acked',
          effectiveCostMicrodollars: stream ? '2' : '4',
        });
        expect(await persistAttemptAndAck(job, connections)).toMatchObject({
          status: 'already_acked',
        });
      }
      expect(new Set(attempts.map((attempt) => attempt.attemptId)).size).toBe(2);
      expect(await redis.get(keys.settledSpend)).toBe('6');
      expect(await redis.get(keys.pendingTotal)).toBe('0');
      const finalized = await withTenant(appPool, ORG_A, async (client) =>
        client.query(
          `SELECT r.status, r.attempt_count, a.cost_status,
                (SELECT count(*)::int FROM trace_payloads t WHERE t.request_id = r.request_id) AS traces
           FROM public.gateway_requests r JOIN public.provider_attempts a USING (request_id, org_id)
          WHERE a.attempt_id = ANY($1::uuid[])`,
          [attempts.map((attempt) => attempt.attemptId)],
        ),
      );
      expect(finalized.rows).toEqual(
        Array.from({ length: 2 }, () => ({
          status: 'completed',
          attempt_count: 1,
          cost_status: 'confirmed',
          traces: 0,
        })),
      );

      await ownerPool.query(
        'UPDATE public.organizations SET monthly_budget_microdollars = 1 WHERE id = $1',
        [ORG_A],
      );
      const budget = await request(active.rawKey);
      expect(budget.json()).toMatchObject({ error: { code: 'BUDGET_EXCEEDED' } });
      await ownerPool.query(
        'UPDATE public.organizations SET monthly_budget_microdollars = 10000 WHERE id = $1',
        [ORG_A],
      );

      const limited = await mintKey(1);
      expect((await request(limited.rawKey)).statusCode).toBe(200);
      expect((await request(limited.rawKey)).statusCode).toBe(429);

      await ownerPool.query(
        'UPDATE public.virtual_keys SET revoked_at = clock_timestamp() WHERE id = $1',
        [active.id],
      );
      expect((await request(active.rawKey)).statusCode).toBe(401);
      expect(attempts).toHaveLength(3);
      expect(upstream.getObservations().map(({ outcome }) => outcome)).toEqual(
        Array(3).fill('completed'),
      );
      const abortKey = await mintKey(60);
      upstream.setActiveFixture('sse.abort-window');
      const base = await app.listen({ host: '127.0.0.1', port: 0 });
      await new Promise<void>((resolve, reject) => {
        const req = httpRequest(
          `${base}/v1/chat/completions`,
          {
            method: 'POST',
            headers: {
              authorization: `Bearer ${abortKey.rawKey}`,
              'content-type': 'application/json',
            },
          },
          (response) => {
            if (response.statusCode !== 200) {
              response.resume();
              reject(new Error('Mock did not open a stream'));
              return;
            }
            response.once('data', () => {
              response.destroy();
              resolve();
            });
          },
        );
        req.once('error', reject);
        req.end(
          JSON.stringify({
            model: MOCK_DETERMINISTIC_MODEL.modelId,
            messages: [{ role: 'user', content: 'Synthetic fixture' }],
            stream: true,
          }),
        );
      });
      const abortedAttempt = attempts.at(-1)!;
      expect(attempts).toHaveLength(4);
      await expect.poll(() => upstream.getObservations().at(-1)?.outcome).toBe('client_abort');
      await expect
        .poll(async () => {
          const pending = await redis.hget(keys.pendingSettle, abortedAttempt.attemptId);
          return pending ? decodeCompletion(pending)?.ledgerOutcome : undefined;
        })
        .toBe('client_aborted');
    } finally {
      await app.close();
      await upstream.stop();
    }
  });
});
