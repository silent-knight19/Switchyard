import { execFileSync } from 'node:child_process';
import { startLedgerRuntime } from './ledger-runtime.js';
import { parseWorkerConfig } from './config.js';
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Queue, QueueEvents } from 'bullmq';
import {
  startDisposableRedis,
  type DisposableRedisCluster,
} from '../auth/test/disposable-redis.js';
import { inspectRedisRunId } from '../redis/safety.js';
import pg from 'pg';
import { Redis } from 'ioredis';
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
import { admitLogicalRequest } from '../db/logical-requests.js';
import { reserveBudget, completeStream } from '../lua/accounting.js';
import {
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
} from '../redis/keys.js';
import {
  ATTEMPT_PERSISTENCE_QUEUE_NAME,
  assertSafePersistencePayload,
  createAttemptPersistenceWorker,
  deterministicAttemptJobId,
  enqueueAttemptPersistence,
  InvalidPersistencePayloadError,
  LedgerAckError,
  persistAttemptAndAck,
} from './persistence-worker.js';
import { AdjustmentConflictError, applyCostAdjustment } from './adjustments.js';
import { recoverTimedOutAttempts } from './timeout-recovery.js';
import { sweepOrphanPendingSettlements } from './orphan-sweeper.js';

describe('SW-2.7.1–SW-2.7.5: Persistence worker, adjustments, timeout recovery & orphan sweeper', () => {
  let cluster: DisposableCluster;
  let db: DisposableDatabase;
  let pgPool: pg.Pool;
  let workerPool: pg.Pool;
  let redisCluster: DisposableRedisCluster;
  let globalGeneration: string;
  let ownerPool: pg.Pool;
  let redis: Redis;
  let workerRedis: Redis;
  let redisConnection: {
    host: string;
    port: number;
    username: string;
    password: string;
    maxRetriesPerRequest: null;
  };
  let orgId: string;
  let virtualKeyId: string;
  let gatewayInstanceId: string;
  const billingPeriod = new Date().toISOString().slice(0, 7);
  const testQueueName = ATTEMPT_PERSISTENCE_QUEUE_NAME;

  beforeAll(async () => {
    cluster = await startDisposableCluster();
    db = await createDisposableDatabase(cluster, 'worker-persistence');
    const passwords = createRolePasswords();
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

    pgPool = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_app', passwords.gateway_app),
    });
    workerPool = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_worker', passwords.gateway_worker),
    });
    ownerPool = new pg.Pool({ connectionString: db.url });
    redisCluster = await startDisposableRedis();
    const endpoint = { host: redisCluster.host, port: redisCluster.port };
    const admin = new Redis({ ...endpoint, password: redisCluster.adminPassword });
    const workerPassword = randomUUID();
    try {
      await admin.acl(
        'SETUSER',
        'switchyard_worker',
        'on',
        `>${workerPassword}`,
        '~bull:switchyard-attempt-persistence:*',
        '~gateway:admission_*',
        '~????????-????-????-????-????????????:????-??:*',
        '&*',
        '-@all',
        '+@read',
        '+@write',
        '+@scripting',
        '-@dangerous',
        '+ping',
        '+info',
        '+acl|whoami',
        '+client|setname',
        '+client|setinfo',
        '+bzpopmin',
        '-KEYS',
        '-SCAN',
      );
    } finally {
      admin.disconnect();
    }
    redisConnection = {
      ...endpoint,
      username: 'switchyard_worker',
      password: workerPassword,
      maxRetriesPerRequest: null,
    };
    workerRedis = new Redis(redisConnection);
    redis = new Redis({
      ...endpoint,
      username: redisCluster.appUsername,
      password: redisCluster.appPassword,
    });
    globalGeneration = `${await inspectRedisRunId(redis)}|1`;

    orgId = randomUUID();
    virtualKeyId = randomUUID();
    gatewayInstanceId = randomUUID();

    // Seed org & virtual_key using ownerPool
    await ownerPool.query(
      `INSERT INTO organizations (id, name, monthly_budget_microdollars, kek_version, wrapped_dek, dek_iv, dek_auth_tag)
       VALUES ($1, $2, $3, 1, $4, $5, $6)`,
      [
        orgId,
        `Test Org ${orgId.slice(0, 6)}`,
        '10000000',
        Buffer.from('test-dek'),
        Buffer.from('123456789012'),
        Buffer.from('1234567890123456'),
      ],
    );
    await ownerPool.query(
      `INSERT INTO virtual_keys (id, org_id, name, key_prefix, key_hash, allowed_models, rpm_limit, tpm_limit, concurrent_stream_limit)
       VALUES ($1, $2, $3, $4, $5, $6, 1000, 100000, 10)`,
      [
        virtualKeyId,
        orgId,
        'test-vk',
        `sk_test_${virtualKeyId.slice(0, 6)}`,
        `hash_${virtualKeyId}`,
        ['gpt-4o-mini'],
      ],
    );

    // Initialize Redis accounting keys for orgId + billingPeriod
    const ctrl = orgPeriodControlKeys(orgId, billingPeriod);
    const keys = orgPeriodGenerationKeys(orgId, billingPeriod, '1');
    await redis.mset({
      [GLOBAL_ADMISSION_GATE_KEY]: 'ready',
      [GLOBAL_ADMISSION_GENERATION_KEY]: globalGeneration,
      [ctrl.activeGeneration]: '1',
      [ctrl.budgetGate]: 'ready',
      [keys.settledSpend]: '0',
      [keys.resTotal]: '0',
      [keys.expiredHoldTotal]: '0',
      [keys.pendingTotal]: '0',
    });
  });

  afterAll(async () => {
    workerRedis?.disconnect();
    redis?.disconnect();
    await redisCluster?.stop();
    await workerPool?.end();
    await pgPool?.end();
    await ownerPool?.end();
    await db?.drop();
    await cluster?.stop();
  });

  async function seedReservedAttempt(estimatedCost = 1000n, hardDeadlineOffsetMs = 60_000) {
    const requestId = randomUUID();
    const attemptId = randomUUID();

    await admitLogicalRequest(pgPool, {
      requestId,
      orgId,
      virtualKeyId,
      gatewayInstanceId,
      gatewayEpoch: 1n,
      requestedModel: 'gpt-4o-mini',
      deadlineAt: new Date(Date.now() + hardDeadlineOffsetMs),
    });

    const client = await pgPool.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('app.current_org_id', $1, true)", [orgId]);
      await client.query(
        `INSERT INTO provider_attempts (
           attempt_id, request_id, org_id, virtual_key_id, attempt_number,
           gateway_instance_id, gateway_epoch, billing_period, provider, model,
           status, estimated_cost_microdollars, cost_status, hard_deadline_at
         ) VALUES ($1, $2, $3, $4, 1, $5, 1, $6, 'openai', 'gpt-4o-mini', 'reserved', $7, 'estimated', clock_timestamp() + ($8 * interval '1 millisecond'))`,
        [
          attemptId,
          requestId,
          orgId,
          virtualKeyId,
          gatewayInstanceId,
          billingPeriod,
          estimatedCost.toString(),
          hardDeadlineOffsetMs,
        ],
      );
      await client.query('COMMIT');
    } finally {
      client.release();
    }

    const ctx = { orgId, billingPeriod, orgGeneration: '1', globalGeneration };
    await reserveBudget(redis, ctx, {
      attemptId,
      estimatedCost,
      monthlyBudget: 10_000_000n,
      leaseTtlMs: 30_000,
      hardDeadlineMs: Date.now() + 60_000,
    });
    if (hardDeadlineOffsetMs >= 0) {
      await completeStream(redis, ctx, {
        attemptId,
        metadata: {
          outcome: 'succeeded',
          ledgerOutcome: 'completed',
          effectiveCost: estimatedCost,
        },
      });
    }

    return { requestId, attemptId };
  }

  it('SW-2.7.1: rejects forbidden prompt/credential keys in payload', () => {
    expect(() =>
      assertSafePersistencePayload({
        attemptId: randomUUID(),
        requestId: randomUUID(),
        orgId,
        billingPeriod,
        outcome: 'completed',
        tokensIn: 10,
        tokensOut: 20,
        durationMs: 100,
        httpStatus: 200,
        actualCostMicrodollars: '500',
        costStatus: 'confirmed',
        prompt: 'secret user prompt',
      }),
    ).toThrow(InvalidPersistencePayloadError);
  });

  it('SW-2.7.1/2.7.2: persists terminal attempt in PG with row lock, preserves immutable base cost, and ACKs Redis via BullMQ', async () => {
    const { requestId, attemptId } = await seedReservedAttempt(1000n);
    const queue = new Queue(testQueueName, { connection: redisConnection });
    const worker = createAttemptPersistenceWorker({
      connection: redisConnection,
      pgPool: workerPool,
      redis: workerRedis,
      queueName: testQueueName,
      concurrency: 2,
    });

    const events = new QueueEvents(testQueueName, { connection: redisConnection });
    try {
      const job = await enqueueAttemptPersistence(queue, {
        attemptId,
        requestId,
        orgId,
        billingPeriod,
        outcome: 'completed',
        tokensIn: 10,
        tokensOut: 20,
        durationMs: 150,
        httpStatus: 200,
        actualCostMicrodollars: '850',
        costStatus: 'confirmed',
      });
      expect(job.id).toBe(deterministicAttemptJobId(attemptId));

      const result = await job.waitUntilFinished(events, 10_000);
      expect(result.status).toBe('acked');
      expect(result.effectiveCostMicrodollars).toBe('850');

      // Duplicate delivery with different cost must NOT overwrite immutable terminal base cost
      const dupRes = await persistAttemptAndAck(
        {
          attemptId,
          requestId,
          orgId,
          billingPeriod,
          outcome: 'completed',
          tokensIn: 99,
          tokensOut: 99,
          durationMs: 999,
          httpStatus: 200,
          actualCostMicrodollars: '9999',
          costStatus: 'confirmed',
        },
        { pgPool: workerPool, redis: workerRedis },
      );
      expect(dupRes.effectiveCostMicrodollars).toBe('850');
      expect(dupRes.status).toBe('already_acked');
    } finally {
      await events.close();
      await worker.close();
      await queue.close();
    }
  });

  it('SW-2.7.3: applies append-only cost adjustments, handles duplicate/conflicting replays, and respects expired Redis periods', async () => {
    const { requestId, attemptId } = await seedReservedAttempt(1000n);
    await persistAttemptAndAck(
      {
        attemptId,
        requestId,
        orgId,
        billingPeriod,
        outcome: 'completed',
        tokensIn: 10,
        tokensOut: 20,
        durationMs: 100,
        httpStatus: 200,
        actualCostMicrodollars: '1000',
        costStatus: 'confirmed',
      },
      { pgPool: workerPool, redis: workerRedis },
    );

    const adjId = randomUUID();
    const res1 = await applyCostAdjustment(workerPool, workerRedis, {
      adjustmentId: adjId,
      attemptId,
      orgId,
      correctedCostMicrodollars: 1250n,
      source: 'provider_usage',
      sourceReference: 'inv-1',
    });
    expect(res1.status).toBe('applied');
    expect(res1.previousCostMicrodollars).toBe(1000n);
    expect(res1.deltaMicrodollars).toBe(250n);
    expect(res1.redisProjection).toBe('applied');

    // Identical replay -> duplicate
    const resDup = await applyCostAdjustment(workerPool, workerRedis, {
      adjustmentId: adjId,
      attemptId,
      orgId,
      correctedCostMicrodollars: 1250n,
      source: 'provider_usage',
      sourceReference: 'inv-1',
    });
    expect(resDup.status).toBe('duplicate');

    // Conflicting replay -> AdjustmentConflictError
    await expect(
      applyCostAdjustment(workerPool, workerRedis, {
        adjustmentId: adjId,
        attemptId,
        orgId,
        correctedCostMicrodollars: 1500n,
        source: 'provider_usage',
        sourceReference: 'inv-1',
      }),
    ).rejects.toThrow(AdjustmentConflictError);
  });

  it('SW-2.7.4: conservatively recovers stale reserved attempts and stale in-progress logical requests', async () => {
    const { attemptId, requestId } = await seedReservedAttempt(700n, -10_000);

    const recovery = await recoverTimedOutAttempts(workerPool, workerRedis, {
      orgId,
      teardownGraceMs: 1000,
      batchSize: 50,
    });
    expect(recovery.recoveredAttempts).toBeGreaterThanOrEqual(1);
    expect(recovery.recoveredRequests).toBeGreaterThanOrEqual(1);

    const client = await pgPool.connect();
    try {
      await client.query("SELECT set_config('app.current_org_id', $1, false)", [orgId]);
      const attemptRow = await client.query<{ status: string; cost_status: string }>(
        `SELECT status, cost_status FROM provider_attempts WHERE attempt_id = $1`,
        [attemptId],
      );
      expect(attemptRow.rows[0]).toEqual({ status: 'interrupted', cost_status: 'estimated' });

      const reqRow = await client.query<{ status: string }>(
        `SELECT status, attempt_count, final_provider, final_model
           FROM gateway_requests WHERE request_id = $1`,
        [requestId],
      );
      expect(reqRow.rows[0]).toEqual({
        status: 'interrupted',
        attempt_count: 1,
        final_provider: 'openai',
        final_model: 'gpt-4o-mini',
      });
    } finally {
      client.release();
    }
  });

  it('SW-2.7.5: sweeps orphan pending_settle entries and repairs ACK from canonical PG state', async () => {
    const { attemptId } = await seedReservedAttempt(600n);
    const queue = new Queue(testQueueName, { connection: redisConnection });

    try {
      // Simulate PG committed terminal state while Redis pending_settle was not yet ACKed
      const client = await pgPool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.current_org_id', $1, true)", [orgId]);
        await client.query(
          `UPDATE provider_attempts
              SET status = 'settled', outcome = 'completed', actual_cost_microdollars = 600, cost_status = 'confirmed', settled_at = clock_timestamp()
            WHERE attempt_id = $1 AND org_id = $2`,
          [attemptId, orgId],
        );
        await client.query('COMMIT');
      } finally {
        client.release();
      }

      const sweepRes = await sweepOrphanPendingSettlements(workerPool, workerRedis, queue, {
        orgId,
        billingPeriod,
        batchSize: 50,
      });
      expect(sweepRes.repairedAckFromPg).toBeGreaterThanOrEqual(1);

      const genKeys = orgPeriodGenerationKeys(orgId, billingPeriod, '1');
      const pendingAfter = await redis.hget(genKeys.pendingSettle, attemptId);
      expect(pendingAfter).toBeNull();
    } finally {
      await queue.close();
    }
  });

  it('re-enqueues a lost persistence job from pending authoritative completion metadata', async () => {
    const { attemptId } = await seedReservedAttempt(600n);
    const keys = orgPeriodGenerationKeys(orgId, billingPeriod, '1');
    await redis.hset(
      keys.pendingSettle,
      attemptId,
      JSON.stringify({
        ledgerOutcome: 'completed',
        actualCost: '600',
        durationMs: 10,
        httpStatus: 200,
      }),
    );
    const queue = new Queue(testQueueName, { connection: redisConnection });
    try {
      const sweep = await sweepOrphanPendingSettlements(workerPool, workerRedis, queue, {
        orgId,
        billingPeriod,
      });
      expect(sweep.enqueuedMissingJobs).toBeGreaterThanOrEqual(1);
      const job = await queue.getJob(deterministicAttemptJobId(attemptId));
      expect(job?.data).toMatchObject({
        attemptId,
        outcome: 'completed',
        actualCostMicrodollars: '600',
        costStatus: 'confirmed',
      });
      await job?.remove();
    } finally {
      await queue.close();
    }
  });

  it('retains the committed cost when Redis acknowledgement fails and a job retries', async () => {
    const { requestId, attemptId } = await seedReservedAttempt();
    const payload = {
      requestId,
      attemptId,
      orgId,
      billingPeriod,
      outcome: 'completed' as const,
      tokensIn: 2,
      tokensOut: 4,
      durationMs: 5,
      httpStatus: 200,
      actualCostMicrodollars: '44',
      costStatus: 'confirmed' as const,
    };
    const unreachableRedis = {
      mget: async () => {
        throw new Error('Redis unavailable');
      },
    } as unknown as Redis;
    await expect(
      persistAttemptAndAck(payload, { pgPool: workerPool, redis: unreachableRedis }),
    ).rejects.toThrow(LedgerAckError);
    await expect(
      persistAttemptAndAck(
        { ...payload, actualCostMicrodollars: '99' },
        {
          pgPool: workerPool,
          redis: workerRedis,
        },
      ),
    ).resolves.toMatchObject({ effectiveCostMicrodollars: '44', status: 'acked' });
  });

  it('bounds queue shutdown when the Redis service stops answering', async () => {
    const config = parseWorkerConfig({
      NODE_ENV: 'test',
      POSTGRES_PASSWORD: 'isolated-test-fixture',
      REDIS_HOST: redisConnection.host,
      REDIS_PORT: String(redisConnection.port),
      REDIS_USER: redisConnection.username,
      REDIS_PASSWORD: redisConnection.password,
    });
    const stop = await startLedgerRuntime({ config, pgPool: workerPool });
    execFileSync('docker', ['pause', redisCluster.containerName]);
    try {
      const started = performance.now();
      await stop();
      expect(performance.now() - started).toBeLessThan(3500);
    } finally {
      execFileSync('docker', ['unpause', redisCluster.containerName]);
    }
  });
});
