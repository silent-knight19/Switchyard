import { randomUUID } from 'node:crypto';
import { Redis } from 'ioredis';
import {
  startDisposableRedis,
  type DisposableRedisCluster,
} from '../auth/test/disposable-redis.js';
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
import {
  allocateNextGeneration,
  cleanupGenerationKeys,
  type OrgPeriodSnapshot,
  publishGenerationAtomic,
  stageGeneration,
  verifyStagedGeneration,
} from './generation.js';
import { hydrateOrgPeriod } from './hydration.js';
import {
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
  RedisGateError,
} from './keys.js';
import {
  assertNotFenced,
  beginGlobalRecovery,
  getGlobalAdmissionGate,
  inspectRedisRunId,
  publishGlobalGeneration,
  setGlobalAdmissionGate,
  verifyGlobalAdmissionState,
} from './safety.js';

describe('Redis safety, generation, and hydration (real Redis + PostgreSQL)', () => {
  let redis: Redis;
  let redisCluster: DisposableRedisCluster;
  let cluster: DisposableCluster;
  let db: DisposableDatabase;
  let pool: pg.Pool;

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
    db = await createDisposableDatabase(cluster, 'redis_hydration');
    const passwords = createRolePasswords();
    await bootstrapDatabase(db, passwords);
    const migratorPool = new pg.Pool({
      connectionString: roleConnectionString(
        db.url,
        'gateway_migrator',
        passwords.gateway_migrator,
      ),
      max: 2,
    });
    try {
      await runMigrations(migratorPool);
    } finally {
      await migratorPool.end();
    }
    pool = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_app', passwords.gateway_app),
      max: 5,
    });
    await pool.query('SELECT 1');
  });

  afterAll(async () => {
    redis?.disconnect();
    await redisCluster?.stop();
    await pool?.end();
    await db?.drop();
    await cluster?.stop();
  });

  it('SW-2.3.1: inspects run_id, manages global gate, and fails closed on mismatch or fencing', async () => {
    expect(() => assertNotFenced(true)).toThrowError(RedisGateError);
    try {
      assertNotFenced(true);
    } catch (err) {
      expect((err as RedisGateError).code).toBe('FENCED');
    }

    const runId = await inspectRedisRunId(redis);
    expect(runId.length).toBeGreaterThan(0);

    expect(await beginGlobalRecovery(redis, 1n)).toBe(`${runId}|1`);
    expect(await getGlobalAdmissionGate(redis)).toBe('recovering');

    await expect(verifyGlobalAdmissionState(redis, 1)).rejects.toThrowError(RedisGateError);

    const gen = await publishGlobalGeneration(redis, runId, 1);
    expect(gen).toBe(`${runId}|1`);
    await setGlobalAdmissionGate(redis, 'ready');

    const verified = await verifyGlobalAdmissionState(redis, 1);
    expect(verified).toEqual({ runId, generation: `${runId}|1` });

    // Epoch mismatch fails closed with RECOVERY_REQUIRED
    await expect(verifyGlobalAdmissionState(redis, 2)).rejects.toThrowError(RedisGateError);
  });

  it('SW-2.3.4: stages, verifies, atomically publishes, and cleans up generations', async () => {
    const orgId = randomUUID();
    const period = '2026-12';
    const runId = await inspectRedisRunId(redis);
    const globalGen = await publishGlobalGeneration(redis, runId, 1);
    await setGlobalAdmissionGate(redis, 'ready');

    const snapshot: OrgPeriodSnapshot = {
      settledSpendMicrodollars: 1500n,
      expiredHoldTotalMicrodollars: 250n,
      reservedTotalMicrodollars: 0n,
      pendingTotalMicrodollars: 0n,
      attempts: [
        { attemptId: randomUUID(), state: 'ACKED' },
        {
          attemptId: randomUUID(),
          state: 'LEASE_EXPIRED_HOLD',
          estimateMicrodollars: 250n,
          gatewayEpoch: 1n,
          hardDeadlineMs: Date.now(),
        },
      ],
      appliedAdjustments: [{ adjustmentId: randomUUID(), deltaMicrodollars: 100n }],
    };

    const { generation, previousGeneration } = await allocateNextGeneration(redis, orgId, period);
    expect(previousGeneration).toBeNull();

    await stageGeneration(redis, orgId, period, generation, snapshot, 1);
    await verifyStagedGeneration(redis, orgId, period, generation, snapshot);
    const control = orgPeriodControlKeys(orgId, period);
    await redis.set(control.budgetGate, 'recovering');
    await expect(
      publishGenerationAtomic(redis, orgId, period, generation, null, 'stale'),
    ).rejects.toThrow(RedisGateError);
    expect(await redis.get(control.activeGeneration)).toBeNull();
    expect(await redis.get(control.budgetGate)).toBe('recovering');
    await publishGenerationAtomic(redis, orgId, period, generation, null, globalGen);
    expect(await redis.get(control.activeGeneration)).toBe(generation);
    expect(await redis.get(control.budgetGate)).toBe('ready');

    const keys = orgPeriodGenerationKeys(orgId, period, generation);
    const heldAttempt = snapshot.attempts.at(1)!;
    expect(await redis.hget(keys.attemptState, heldAttempt.attemptId)).toBe('LEASE_EXPIRED_HOLD');
    expect(await redis.hget(keys.resAmt, heldAttempt.attemptId)).toBe('250');
    await cleanupGenerationKeys(redis, orgId, period, generation);
    expect(await redis.get(keys.settledSpend)).toBeNull();
    await redis.unlink(control.activeGeneration, control.budgetGate);
  });

  it('SW-2.3.3: hydrates org-period from PostgreSQL under session advisory lock', async () => {
    const orgId = randomUUID();
    const period = '2026-12';
    const runId = await inspectRedisRunId(redis);
    const globalGen = await publishGlobalGeneration(redis, runId, 1);
    await setGlobalAdmissionGate(redis, 'ready');

    const options = {
      pool,
      redis,
      orgId,
      billingPeriod: period,
      expectedGlobalGeneration: globalGen,
    };
    const [result, parallel] = await Promise.all([
      hydrateOrgPeriod(options),
      hydrateOrgPeriod(options),
    ]);
    expect(parallel.generation).toBe(result.generation);
    expect(result.previousGeneration).toBeNull();
    expect(parallel.previousGeneration).toBeNull();
    const built = result.snapshot ?? parallel.snapshot;
    expect(built?.settledSpendMicrodollars).toBe(0n);
    expect(built?.expiredHoldTotalMicrodollars).toBe(0n);
    expect([result.snapshot, parallel.snapshot].filter(Boolean)).toHaveLength(1);

    const control = orgPeriodControlKeys(orgId, period);
    expect(await redis.get(control.activeGeneration)).toBe(result.generation);
    expect(await redis.get(control.budgetGate)).toBe('ready');

    await cleanupGenerationKeys(redis, orgId, period, result.generation);
    await redis.unlink(
      control.activeGeneration,
      control.budgetGate,
      GLOBAL_ADMISSION_GATE_KEY,
      GLOBAL_ADMISSION_GENERATION_KEY,
    );
  });
});
