import { execFileSync } from 'node:child_process';
import { GatewayRecovery } from './gateway-recovery.js';
import { randomUUID } from 'node:crypto';
import { Redis } from 'ioredis';
import {
  startDisposableRedis,
  type DisposableRedisCluster,
} from '../auth/test/disposable-redis.js';
import { ackLedger, reserveBudget } from '../lua/accounting.js';
import { ACCOUNTING_REBUILD_LOCK_KEY, toPgBigintParam } from '../db/advisory-locks.js';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runMigrations } from '../db/migrate.js';
import {
  bootstrapDatabase,
  createDisposableDatabase,
  createRolePasswords,
  type DisposableCluster,
  type DisposableDatabase,
  roleConnectionString,
  startDisposableCluster,
} from '../db/test/disposable-pg.js';
import { LifecycleCoordinator } from '../lifecycle/state.js';
import {
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  GLOBAL_REBUILD_REQUEST_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
  RedisGateError,
} from '../redis/keys.js';
import {
  inspectRedisRunId,
  beginGlobalRecovery,
  publishGlobalGeneration,
  setGlobalAdmissionGate,
} from '../redis/safety.js';
import {
  checkAdmissionHealth,
  classifyRedisWriteError,
  drainInFlightRequests,
  triggerAdmissionStop,
} from './admission-stop.js';
import { persistDirectDurableCompletion, runGlobalStagedRebuild } from './global-rebuild.js';
import { AccountingMetricsRegistry } from './metrics.js';
import { reconcileOrgPeriod } from './reconciliation.js';

function barrier() {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

describe('Subphase 2.8: Global recovery, reconciliation, fault injection & metrics (real PG + Redis)', () => {
  let cluster: DisposableCluster;
  let db: DisposableDatabase;
  let pool: pg.Pool;
  let owner: pg.Pool;
  let worker: pg.Pool;
  let redisCluster: DisposableRedisCluster;
  let redis: Redis;

  beforeAll(async () => {
    redisCluster = await startDisposableRedis();
    redis = new Redis({
      host: redisCluster.host,
      port: redisCluster.port,
      username: redisCluster.appUsername,
      password: redisCluster.appPassword,
      maxRetriesPerRequest: 1,
    });
    await redis.ping();

    cluster = await startDisposableCluster();
    db = await createDisposableDatabase(cluster, 'recovery_db_test');
    const passwords = createRolePasswords();
    await bootstrapDatabase(db, passwords);
    const migratorPool = new pg.Pool({
      connectionString: roleConnectionString(
        db.url,
        'gateway_migrator',
        passwords.gateway_migrator,
      ),
    });
    await runMigrations(migratorPool);
    await migratorPool.end();

    owner = new pg.Pool({ connectionString: db.url });
    worker = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_worker', passwords.gateway_worker),
    });
    pool = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_app', passwords.gateway_app),
    });
  }, 30_000);

  afterAll(async () => {
    redis?.disconnect();
    await redisCluster?.stop();
    await pool?.end();
    await worker?.end();
    await owner?.end();
    await db?.drop().catch(() => {});
    await cluster?.stop().catch(() => {});
  });

  async function seedOrgWithAttempt(
    orgId: string,
    billingPeriod: string,
    attemptId: string,
    status: string,
    estimatedMicrodollars: bigint,
    effectiveMicrodollars: bigint,
  ): Promise<void> {
    const client = await owner.connect();
    try {
      await client.query('BEGIN');
      await client.query(`SELECT set_config('app.current_org_id', $1, true)`, [orgId]);
      await client.query(
        `INSERT INTO organizations (id, name, monthly_budget_microdollars, kek_version, wrapped_dek, dek_iv, dek_auth_tag)
         VALUES ($1, $2, 1000000, 1, 'test-wrapped-dek', 'test-iv', 'test-tag')
         ON CONFLICT (id) DO NOTHING`,
        [orgId, `Org ${orgId.slice(0, 8)}`],
      );
      const vkId = randomUUID();
      const reqId = randomUUID();
      await client.query(
        `INSERT INTO virtual_keys (id, org_id, name, key_prefix, key_hash, allowed_models, rpm_limit, tpm_limit, concurrent_stream_limit)
         VALUES ($1, $2, 'test-vk', 'sy_test', $3, ARRAY['gpt-4o-mini']::text[], 60, 100000, 10)
         ON CONFLICT (id) DO NOTHING`,
        [vkId, orgId, `hash-${vkId}`],
      );
      const gwInstanceId = randomUUID();
      await client.query(
        `INSERT INTO gateway_requests (request_id, org_id, virtual_key_id, gateway_instance_id, gateway_epoch, billing_period, requested_model, status, cache_status, admitted_at, deadline_at)
         VALUES ($1, $2, $3, $4, 1, $5, 'gpt-4o-mini', 'in_progress', 'miss', ($5 || '-01T00:00:00Z')::timestamptz, NOW() + INTERVAL '5 minutes')
         ON CONFLICT (request_id) DO NOTHING`,
        [reqId, orgId, vkId, gwInstanceId, billingPeriod],
      );
      await client.query(
        `INSERT INTO provider_attempts (
           attempt_id, request_id, org_id, virtual_key_id, attempt_number, gateway_instance_id,
           gateway_epoch, billing_period, provider, model, status, cost_status,
           estimated_cost_microdollars, actual_cost_microdollars, hard_deadline_at
         ) VALUES ($1, $2, $3, $4, 1, $5, 1, $6, 'openai', 'gpt-4o-mini', $7, $8, $9, $10, NOW() + INTERVAL '5 minutes')
         ON CONFLICT (attempt_id) DO NOTHING`,
        [
          attemptId,
          reqId,
          orgId,
          vkId,
          gwInstanceId,
          billingPeriod,
          status,
          status === 'reserved' ? 'estimated' : 'confirmed',
          estimatedMicrodollars.toString(),
          status === 'reserved' ? null : effectiveMicrodollars.toString(),
        ],
      );
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  it('SW-2.8.1: fails closed on missing gate, missing generation, run_id mismatch, and drains in-flight requests', async () => {
    await redis.del(GLOBAL_ADMISSION_GATE_KEY, GLOBAL_ADMISSION_GENERATION_KEY);

    await expect(checkAdmissionHealth(redis, 1)).rejects.toThrow(RedisGateError);

    await setGlobalAdmissionGate(redis, 'ready');
    await expect(checkAdmissionHealth(redis, 1)).rejects.toThrow(/MISSING_GENERATION/);

    const runId = await inspectRedisRunId(redis);
    await publishGlobalGeneration(redis, runId, 1);
    const healthy = await checkAdmissionHealth(redis, 1, runId);
    expect(healthy.runId).toBe(runId);

    await expect(checkAdmissionHealth(redis, 1, 'different-run-id')).rejects.toThrow(
      /REDIS_RUN_ID_MISMATCH/,
    );

    const lifecycle = new LifecycleCoordinator();
    lifecycle.setReady();
    const metrics = new AccountingMetricsRegistry();
    const stopRes = await triggerAdmissionStop(redis, lifecycle, 'REDIS_RESTART', metrics);
    expect(stopRes.redisGateUpdated).toBe(true);
    expect(lifecycle.isShuttingDown()).toBe(true);
    expect(metrics.snapshot().accountingGateState.global).toBe('recovering');
    expect(metrics.snapshot().recoveryFailuresTotal.REDIS_RESTART).toBe(1);

    let inFlight = 2;
    setTimeout(() => {
      inFlight = 0;
    }, 30);
    const drain = await drainInFlightRequests({
      getInFlightCount: () => inFlight,
      timeoutMs: 500,
      pollIntervalMs: 10,
    });
    expect(drain.drained).toBe(true);
    expect(drain.remaining).toBe(0);

    expect(
      classifyRedisWriteError(new Error('OOM command not allowed when used memory > maxmemory')),
    ).toBe('NOEVICTION_WRITE_FAILURE');
    expect(classifyRedisWriteError(new Error('WRONGTYPE Operation against a key'))).toBe(
      'DETECTED_CORRUPTION',
    );
    expect(classifyRedisWriteError(new Error('Connection is closed'))).toBe(
      'UNCERTAIN_LUA_MUTATION',
    );
  });

  it('SW-2.8.2 & SW-2.8.3: global staged rebuild, reconciliation, drift detection, and generation-fenced callbacks', async () => {
    const orgId = randomUUID();
    const billingPeriod = '2026-12';
    const attemptId = randomUUID();
    await seedOrgWithAttempt(orgId, billingPeriod, attemptId, 'settled', 5000n, 4200n);

    const metrics = new AccountingMetricsRegistry();
    const generation = await beginGlobalRecovery(redis, 7n);
    const rebuild = await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod, metrics });
    expect(rebuild).toMatchObject({ orgsHydrated: 1, globalGeneration: generation });
    expect(metrics.snapshot().accountingGateState.global).toBe('ready');
    expect(metrics.snapshot().recoveryDurationMs.count).toBe(1);

    const controlForAttempt = orgPeriodControlKeys(orgId, billingPeriod);
    const current = await redis.get(controlForAttempt.activeGeneration);
    expect(
      await ackLedger(
        redis,
        {
          orgId,
          billingPeriod,
          orgGeneration: current!,
          globalGeneration: 'stale-gen|999',
        },
        { attemptId, committedCost: 4200n },
      ),
    ).toMatchObject({ status: 'FENCED' });

    // Simulate Redis drift and verify reconciliation closes affected gate without guessing
    const control = orgPeriodControlKeys(orgId, billingPeriod);
    const activeGen = await redis.get(control.activeGeneration);
    expect(activeGen).not.toBeNull();
    const genKeys = orgPeriodGenerationKeys(orgId, billingPeriod, activeGen!);
    await redis.set(genKeys.settledSpend, '9999');

    const recon = await reconcileOrgPeriod(pool, redis, orgId, billingPeriod, metrics);
    expect(recon.consistent).toBe(false);
    expect(recon.driftMicrodollars).toBe(9999n - 4200n);
    expect(recon.gateClosed).toBe(true);
    expect(await redis.get(control.budgetGate)).toBe('recovering');
    expect(metrics.snapshot().budgetEquationDriftMicrodollars[`${orgId}:${billingPeriod}`]).toBe(
      5799n,
    );
  });

  it('preserves known SQL costs across a lost Redis projection and separates UTC periods', async () => {
    const orgId = randomUUID();
    const decAttempt = randomUUID();
    await seedOrgWithAttempt(orgId, '2026-12', decAttempt, 'reserved', 3000n, 0n);
    await seedOrgWithAttempt(orgId, '2027-01', randomUUID(), 'settled', 2000n, 1500n);
    const completion = {
      pool,
      orgId,
      billingPeriod: '2026-12',
      attemptId: decAttempt,
      status: 'settled' as const,
      outcome: 'completed' as const,
      actualCostMicrodollars: 2800n,
    };
    expect(await persistDirectDurableCompletion(completion)).toEqual({ updated: true });
    expect(await persistDirectDurableCompletion(completion)).toEqual({ updated: false });

    const admin = new Redis({
      host: redisCluster.host,
      port: redisCluster.port,
      password: redisCluster.adminPassword,
    });
    try {
      await admin.flushall();
    } finally {
      admin.disconnect();
    }
    await expect(checkAdmissionHealth(redis, 8)).rejects.toThrow(RedisGateError);
    expect(
      await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod: '2027-01' }),
    ).toBeNull();
    await beginGlobalRecovery(redis, 8n);
    expect(
      await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod: '2027-01', batchSize: 1 }),
    ).toMatchObject({ orgsHydrated: 2 });
    expect(await reconcileOrgPeriod(worker, redis, orgId, '2026-12')).toMatchObject({
      consistent: true,
      pgCanonicalTotalMicrodollars: 2800n,
    });
    expect(await reconcileOrgPeriod(worker, redis, orgId, '2027-01')).toMatchObject({
      consistent: true,
      pgCanonicalTotalMicrodollars: 1500n,
    });
  });

  it('blocks reopen while a ledger transaction holds the shared rebuild lock', async () => {
    const holder = await pool.connect();
    try {
      await holder.query('BEGIN');
      await holder.query('SELECT pg_advisory_xact_lock_shared($1::bigint)', [
        toPgBigintParam(ACCOUNTING_REBUILD_LOCK_KEY),
      ]);
      await beginGlobalRecovery(redis, 9n);
      expect(
        await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod: '2026-12' }),
      ).toBeNull();
      expect(await redis.get(GLOBAL_ADMISSION_GATE_KEY)).toBe('recovering');
      await holder.query('COMMIT');
    } finally {
      holder.release();
    }
    expect(
      await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod: '2026-12' }),
    ).not.toBeNull();
    expect(await redis.get(GLOBAL_ADMISSION_GATE_KEY)).toBe('ready');
  });

  it('denies reservations after a partial Redis mutation and rebuilds from SQL', async () => {
    const orgId = randomUUID();
    const billingPeriod = '2026-12';
    await seedOrgWithAttempt(orgId, billingPeriod, randomUUID(), 'reserved', 3000n, 0n);
    const globalGeneration = await beginGlobalRecovery(redis, 10n);
    await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod });
    const control = orgPeriodControlKeys(orgId, billingPeriod);
    const orgGeneration = (await redis.get(control.activeGeneration))!;
    const keys = orgPeriodGenerationKeys(orgId, billingPeriod, orgGeneration);
    await expect(
      redis.eval(
        "redis.call('LPUSH', KEYS[1], 'bad'); return redis.error_reply('simulated partial failure')",
        1,
        keys.resExp,
      ),
    ).rejects.toThrow('simulated partial failure');
    expect(
      await reserveBudget(
        redis,
        { orgId, billingPeriod, globalGeneration, orgGeneration },
        {
          attemptId: randomUUID(),
          estimatedCost: 500n,
          monthlyBudget: 10000n,
          leaseTtlMs: 5000,
          hardDeadlineMs: Date.now() + 10000,
        },
      ),
    ).toMatchObject({ status: 'INVALID_KEY_TYPE' });
    await beginGlobalRecovery(redis, 10n);
    await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod });
    expect(
      await reconcileOrgPeriod(worker, redis, orgId, billingPeriod, undefined, true),
    ).toMatchObject({
      consistent: true,
      redisExpiredHoldTotalMicrodollars: 3000n,
    });
  });

  it('preserves authoritative pending usage when rebuilding a reserved SQL attempt', async () => {
    const orgId = randomUUID();
    const billingPeriod = '2026-12';
    const attemptId = randomUUID();
    await seedOrgWithAttempt(orgId, billingPeriod, attemptId, 'reserved', 3000n, 0n);
    await beginGlobalRecovery(redis, 11n);
    await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod });

    const control = orgPeriodControlKeys(orgId, billingPeriod);
    const generation = (await redis.get(control.activeGeneration))!;
    const keys = orgPeriodGenerationKeys(orgId, billingPeriod, generation);
    await redis.hset(
      keys.pendingSettle,
      attemptId,
      JSON.stringify({
        ledgerOutcome: 'completed',
        actualCost: '2500',
        inputTokens: 5,
        outputTokens: 10,
      }),
    );

    await beginGlobalRecovery(redis, 11n);
    await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod });
    expect(
      await reconcileOrgPeriod(worker, redis, orgId, billingPeriod, undefined, true),
    ).toMatchObject({
      consistent: true,
      pgCanonicalTotalMicrodollars: 2500n,
      redisExpiredHoldTotalMicrodollars: 0n,
    });
  });

  it('requires recovery after a standalone Redis restart before admitting again', async () => {
    const epoch = 12n;
    const runId = await inspectRedisRunId(redis);
    await beginGlobalRecovery(redis, epoch);
    await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod: '2026-12' });
    redis.disconnect();
    execFileSync('docker', ['restart', '--time', '1', redisCluster.containerName]);
    const mapping = execFileSync('docker', ['port', redisCluster.containerName, '6379'], {
      encoding: 'utf8',
    }).trim();
    redisCluster.port = Number(mapping.slice(mapping.lastIndexOf(':') + 1));
    redis = new Redis({
      host: redisCluster.host,
      port: redisCluster.port,
      username: redisCluster.appUsername,
      password: redisCluster.appPassword,
      maxRetriesPerRequest: 1,
    });
    redis.on('error', () => {});
    await expect.poll(() => inspectRedisRunId(redis), { timeout: 5000 }).not.toBe(runId);
    await expect(checkAdmissionHealth(redis, epoch, runId)).rejects.toThrow(RedisGateError);
    expect(
      await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod: '2026-12' }),
    ).toBeNull();
    await beginGlobalRecovery(redis, epoch);
    await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod: '2026-12' });
    expect((await checkAdmissionHealth(redis, epoch)).runId).not.toBe(runId);
  });

  it('keeps the process fail-closed during noeviction OOM and hands recovery to the worker', async () => {
    const epoch = 13n;
    const orgId = randomUUID();
    const billingPeriod = '2026-12';
    await seedOrgWithAttempt(orgId, billingPeriod, randomUUID(), 'settled', 10n, 10n);
    const globalGeneration = await beginGlobalRecovery(redis, epoch);
    await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod });
    const control = orgPeriodControlKeys(orgId, billingPeriod);
    const orgGeneration = (await redis.get(control.activeGeneration))!;
    const recovering = new GatewayRecovery(redis, epoch);
    const admin = new Redis({
      host: redisCluster.host,
      port: redisCluster.port,
      password: redisCluster.adminPassword,
    });
    try {
      await expect
        .poll(() => recovering.metrics.snapshot().accountingGateState.global, { timeout: 5000 })
        .toBe('ready');
      await admin.config('SET', 'maxmemory', '1');
      await expect(
        recovering.track(() =>
          reserveBudget(
            redis,
            {
              orgId,
              billingPeriod,
              globalGeneration,
              orgGeneration,
            },
            {
              attemptId: randomUUID(),
              estimatedCost: 1n,
              monthlyBudget: 100n,
              leaseTtlMs: 5000,
              hardDeadlineMs: Date.now() + 6000,
            },
          ),
        ),
      ).rejects.toThrow(RedisGateError);
      await expect(recovering.track(async () => 'dispatch')).rejects.toThrow(RedisGateError);
      await admin.config('SET', 'maxmemory', '67108864');
      await expect
        .poll(() => redis.get(GLOBAL_ADMISSION_GATE_KEY), { timeout: 5000 })
        .toBe('recovering');
      await expect
        .poll(
          async () =>
            (await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod }))
              ?.globalGeneration,
          { timeout: 5000 },
        )
        .toBe(globalGeneration);
      await expect
        .poll(async () => recovering.track(async () => 'dispatch').catch(() => 'blocked'), {
          timeout: 5000,
        })
        .toBe('dispatch');
    } finally {
      recovering.stop();
      await admin.config('SET', 'maxmemory', '67108864').catch(() => {});
      admin.disconnect();
    }
  }, 20_000);

  it('publishes a rebuild request only after an aborted callback commits known usage', async () => {
    const orgId = randomUUID();
    const billingPeriod = '2026-12';
    const attemptId = randomUUID();
    const epoch = 14n;
    await seedOrgWithAttempt(orgId, billingPeriod, attemptId, 'reserved', 3000n, 0n);
    await beginGlobalRecovery(redis, epoch);
    await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod });
    const recovery = new GatewayRecovery(redis, epoch);
    const aborted = barrier();
    const resume = barrier();
    let operation: Promise<unknown> | undefined;
    try {
      await expect
        .poll(() => recovery.metrics.snapshot().accountingGateState.global, { timeout: 5000 })
        .toBe('ready');
      operation = recovery.track(async (signal) => {
        signal.addEventListener('abort', () => aborted.release(), { once: true });
        await resume.promise;
        return persistDirectDurableCompletion({
          pool,
          orgId,
          billingPeriod,
          attemptId,
          status: 'settled',
          outcome: 'completed',
          actualCostMicrodollars: 2400n,
        });
      });
      recovery.requestRecovery();
      await aborted.promise;
      await expect.poll(() => redis.get(GLOBAL_REBUILD_REQUEST_KEY)).toBe('');
      expect(await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod })).toBeNull();
      resume.release();
      await expect(operation).resolves.toEqual({ updated: true });
      await expect.poll(() => redis.get(GLOBAL_REBUILD_REQUEST_KEY)).toBeTruthy();
      await runGlobalStagedRebuild({ pool: worker, redis, billingPeriod });
      expect(
        await reconcileOrgPeriod(worker, redis, orgId, billingPeriod, undefined, true),
      ).toMatchObject({
        consistent: true,
        pgCanonicalTotalMicrodollars: 2400n,
      });
    } finally {
      resume.release();
      await operation?.catch(() => {});
      recovery.stop();
    }
  }, 15_000);
});
