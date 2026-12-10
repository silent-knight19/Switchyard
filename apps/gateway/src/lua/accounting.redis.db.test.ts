import { randomUUID } from 'node:crypto';
import { Redis } from 'ioredis';
import {
  startDisposableRedis,
  type DisposableRedisCluster,
} from '../auth/test/disposable-redis.js';
import { inspectRedisRunId } from '../redis/safety.js';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  ackLedger,
  type AccountingContext,
  cancelReservation,
  completeStream,
  expireLeases,
  MAX_MICRODOLLARS,
  renewLease,
  reserveBudget,
} from './accounting.js';
import {
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
  RedisGateError,
} from '../redis/keys.js';

const BILLING_PERIOD = '2026-12';

describe('Atomic Redis Lua financial transition machine (SW-2.4.1–SW-2.4.5)', () => {
  let redis: Redis;
  let cluster: DisposableRedisCluster;
  let ctx: AccountingContext;

  beforeAll(async () => {
    cluster = await startDisposableRedis();
    redis = new Redis({
      host: cluster.host,
      port: cluster.port,
      username: cluster.appUsername,
      password: cluster.appPassword,
      maxRetriesPerRequest: 1,
    });
    await redis.ping();
  });

  afterAll(async () => {
    redis?.disconnect();
    await cluster?.stop();
  });

  beforeEach(async () => {
    const orgId = randomUUID();
    const orgGeneration = 'gen-1';
    const globalGeneration = `${await inspectRedisRunId(redis)}|1`;
    ctx = {
      orgId,
      billingPeriod: BILLING_PERIOD,
      orgGeneration,
      globalGeneration,
    };

    const ctrl = orgPeriodControlKeys(orgId, BILLING_PERIOD);
    const keys = orgPeriodGenerationKeys(orgId, BILLING_PERIOD, orgGeneration);
    await redis.mset({
      [GLOBAL_ADMISSION_GATE_KEY]: 'ready',
      [GLOBAL_ADMISSION_GENERATION_KEY]: globalGeneration,
      [ctrl.activeGeneration]: orgGeneration,
      [ctrl.budgetGate]: 'ready',
      [keys.settledSpend]: '0',
      [keys.resTotal]: '0',
      [keys.expiredHoldTotal]: '0',
      [keys.pendingTotal]: '0',
    });
  });

  it('SW-2.4.1/2/3/4: enforces full happy-path lifecycle and monetary conservation', async () => {
    const attemptId = randomUUID();
    const budget = 1_000_000n;
    const estimate = 400_000n;
    const effective = 350_000n;
    const committed = 320_000n;
    const genKeys = orgPeriodGenerationKeys(ctx.orgId, ctx.billingPeriod, ctx.orgGeneration);

    const res1 = await reserveBudget(redis, ctx, {
      attemptId,
      estimatedCost: estimate,
      monthlyBudget: budget,
      leaseTtlMs: 30_000,
      hardDeadlineMs: Date.now() + 60_000,
    });
    expect(res1.status).toBe('RESERVED');
    expect(res1.attemptState).toBe('RESERVED_ACTIVE');
    expect(await redis.get(genKeys.resTotal)).toBe('400000');

    const renew = await renewLease(redis, ctx, { attemptId, leaseTtlMs: 30_000 });
    expect(renew.status).toBe('RENEWED');

    const complete = await completeStream(redis, ctx, {
      attemptId,
      metadata: {
        outcome: 'succeeded',
        effectiveCost: effective,
        model: 'gpt-4o-mini',
        provider: 'openai',
        inputTokens: 100,
        outputTokens: 50,
      },
    });
    expect(complete.status).toBe('PENDING_SETTLE');
    expect(await redis.get(genKeys.resTotal)).toBe('0');
    expect(await redis.get(genKeys.pendingTotal)).toBe('350000');

    const ack = await ackLedger(redis, ctx, { attemptId, committedCost: committed });
    expect(ack.status).toBe('ACKED');
    expect(await redis.get(genKeys.pendingTotal)).toBe('0');
    expect(await redis.get(genKeys.settledSpend)).toBe('320000');
    expect(await redis.hget(genKeys.attemptState, attemptId)).toBe('ACKED');
  });

  it('SW-2.4.2: transitions expired leases to LEASE_EXPIRED_HOLD without releasing budget', async () => {
    const attemptId = randomUUID();
    const genKeys = orgPeriodGenerationKeys(ctx.orgId, ctx.billingPeriod, ctx.orgGeneration);

    await reserveBudget(redis, ctx, {
      attemptId,
      estimatedCost: 500_000n,
      monthlyBudget: 800_000n,
      leaseTtlMs: 1,
      hardDeadlineMs: Date.now() + 60_000,
    });

    await new Promise((r) => setTimeout(r, 15));

    const expired = await expireLeases(redis, ctx, 100);
    expect(expired.status).toBe('OK');
    expect(expired.expiredCount).toBe(1);
    expect(await redis.get(genKeys.resTotal)).toBe('0');
    expect(await redis.get(genKeys.expiredHoldTotal)).toBe('500000');
    expect(await redis.hget(genKeys.attemptState, attemptId)).toBe('LEASE_EXPIRED_HOLD');

    // Renewing an expired lease must fail with EXPIRED
    const renew = await renewLease(redis, ctx, { attemptId, leaseTtlMs: 30_000 });
    expect(renew.status).toBe('EXPIRED');

    // Budget is still held: a new 400_000n reservation exceeds 800_000n
    const second = await reserveBudget(redis, ctx, {
      attemptId: randomUUID(),
      estimatedCost: 400_000n,
      monthlyBudget: 800_000n,
      leaseTtlMs: 30_000,
      hardDeadlineMs: Date.now() + 60_000,
    });
    expect(second.status).toBe('REJECTED_BUDGET');

    // Completing from LEASE_EXPIRED_HOLD drains expired_hold_total into pending_total
    const complete = await completeStream(redis, ctx, {
      attemptId,
      metadata: { outcome: 'succeeded', effectiveCost: 450_000n },
    });
    expect(complete.status).toBe('PENDING_SETTLE');
    expect(await redis.get(genKeys.expiredHoldTotal)).toBe('0');
    expect(await redis.get(genKeys.pendingTotal)).toBe('450000');
  });

  it('SW-2.4.4/5: enforces duplicate, reordered, and terminal-state invariants', async () => {
    const attemptId = randomUUID();
    await reserveBudget(redis, ctx, {
      attemptId,
      estimatedCost: 100_000n,
      monthlyBudget: 1_000_000n,
      leaseTtlMs: 30_000,
      hardDeadlineMs: Date.now() + 60_000,
    });

    // Duplicate RESERVE
    const dup = await reserveBudget(redis, ctx, {
      attemptId,
      estimatedCost: 100_000n,
      monthlyBudget: 1_000_000n,
      leaseTtlMs: 30_000,
      hardDeadlineMs: Date.now() + 60_000,
    });
    expect(dup.status).toBe('DUPLICATE');

    // Cancel with rollback proof
    const cancel = await cancelReservation(redis, ctx, {
      attemptId,
      proof: { mode: 'ROLLBACK', pgAdmissionRolledBack: true },
    });
    expect(cancel.status).toBe('CANCELLED');

    // Cannot resurrect CANCELLED via RESERVE, COMPLETE_STREAM, or ACK_LEDGER
    expect(
      (
        await reserveBudget(redis, ctx, {
          attemptId,
          estimatedCost: 100_000n,
          monthlyBudget: 1_000_000n,
          leaseTtlMs: 30_000,
          hardDeadlineMs: Date.now() + 60_000,
        })
      ).status,
    ).toBe('DUPLICATE');

    expect(
      (
        await completeStream(redis, ctx, {
          attemptId,
          metadata: { outcome: 'succeeded', effectiveCost: 100_000n },
        })
      ).status,
    ).toBe('INVARIANT_VIOLATION');

    expect((await ackLedger(redis, ctx, { attemptId, committedCost: 100_000n })).status).toBe(
      'INVARIANT_VIOLATION',
    );

    // Repeated ACK on ACKED is NOOP; CANCEL on PENDING_SETTLE/ACKED is REJECTED
    const attempt2 = randomUUID();
    await reserveBudget(redis, ctx, {
      attemptId: attempt2,
      estimatedCost: 100_000n,
      monthlyBudget: 1_000_000n,
      leaseTtlMs: 30_000,
      hardDeadlineMs: Date.now() + 60_000,
    });
    await completeStream(redis, ctx, {
      attemptId: attempt2,
      metadata: { outcome: 'succeeded', effectiveCost: 90_000n },
    });
    expect(
      (
        await cancelReservation(redis, ctx, {
          attemptId: attempt2,
          proof: { mode: 'ROLLBACK', pgAdmissionRolledBack: true },
        })
      ).status,
    ).toBe('REJECTED');

    await ackLedger(redis, ctx, { attemptId: attempt2, committedCost: 90_000n });
    expect(
      (await ackLedger(redis, ctx, { attemptId: attempt2, committedCost: 90_000n })).status,
    ).toBe('NOOP');
  });

  it('SW-2.4.5: enforces budget under concurrent reservations', async () => {
    const results = await Promise.all(
      Array.from({ length: 10 }, () =>
        reserveBudget(redis, ctx, {
          attemptId: randomUUID(),
          estimatedCost: 300_000n,
          monthlyBudget: 1_000_000n,
          leaseTtlMs: 30_000,
          hardDeadlineMs: Date.now() + 60_000,
        }),
      ),
    );

    const reserved = results.filter((r) => r.status === 'RESERVED');
    const rejected = results.filter((r) => r.status === 'REJECTED_BUDGET');
    expect(reserved).toHaveLength(3);
    expect(rejected).toHaveLength(7);

    const genKeys = orgPeriodGenerationKeys(ctx.orgId, ctx.billingPeriod, ctx.orgGeneration);
    expect(await redis.get(genKeys.resTotal)).toBe('900000');
  });

  it('SW-2.4.5: fails preflight on wrong key type and monetary boundaries', async () => {
    const genKeys = orgPeriodGenerationKeys(ctx.orgId, ctx.billingPeriod, ctx.orgGeneration);
    await redis.set(genKeys.resExp, 'wrong-type-string');

    const wrongType = await reserveBudget(redis, ctx, {
      attemptId: randomUUID(),
      estimatedCost: 100_000n,
      monthlyBudget: 1_000_000n,
      leaseTtlMs: 30_000,
      hardDeadlineMs: Date.now() + 60_000,
    });
    expect(wrongType.status).toBe('INVALID_KEY_TYPE');

    await redis.del(genKeys.resExp);
    const maxBoundary = await reserveBudget(redis, ctx, {
      attemptId: randomUUID(),
      estimatedCost: MAX_MICRODOLLARS,
      monthlyBudget: MAX_MICRODOLLARS,
      leaseTtlMs: 30_000,
      hardDeadlineMs: Date.now() + 60_000,
    });
    expect(maxBoundary.status).toBe('RESERVED');
  });

  it('requires matching old-epoch ownership and an elapsed deadline plus grace', async () => {
    const keys = orgPeriodGenerationKeys(ctx.orgId, ctx.billingPeriod, ctx.orgGeneration);
    const attemptId = randomUUID();
    const hardDeadlineMs = Date.now() + 60_000;
    expect(
      await reserveBudget(redis, ctx, {
        attemptId,
        estimatedCost: 2n,
        monthlyBudget: 10n,
        leaseTtlMs: 1000,
        hardDeadlineMs,
      }),
    ).toMatchObject({ status: 'RESERVED' });
    expect(await redis.hget(keys.resOwner, attemptId)).toBe(`1:${hardDeadlineMs}`);

    const proof = {
      mode: 'OLD_EPOCH_FENCED',
      reservationEpoch: 1n,
      oldEpochFenced: true,
      oldProcessConfirmedStopped: true,
      deadlineAndGraceElapsed: true,
      pgAttemptRowVerifiedAbsent: true,
    } as const;
    expect(await cancelReservation(redis, ctx, { attemptId, proof })).toMatchObject({
      status: 'REJECTED',
    });
    const nextCtx = { ...ctx, globalGeneration: `${await inspectRedisRunId(redis)}|2` };
    await redis.set(GLOBAL_ADMISSION_GENERATION_KEY, nextCtx.globalGeneration);
    expect(await cancelReservation(redis, nextCtx, { attemptId, proof })).toMatchObject({
      status: 'REJECTED',
    });
    await redis.hset(keys.resOwner, attemptId, `1:${Date.now() - 10_000}`);
    expect(
      await cancelReservation(redis, nextCtx, {
        attemptId,
        proof: { ...proof, reservationEpoch: 2n },
      }),
    ).toMatchObject({ status: 'REJECTED' });
    expect(await redis.get(keys.resTotal)).toBe('2');
    expect(await cancelReservation(redis, nextCtx, { attemptId, proof })).toMatchObject({
      status: 'CANCELLED',
    });
    expect(await redis.get(keys.resTotal)).toBe('0');
    expect(await redis.hget(keys.resOwner, attemptId)).toBeNull();
  });

  it('rejects a missing counter without reserving or assuming zero spend', async () => {
    const keys = orgPeriodGenerationKeys(ctx.orgId, ctx.billingPeriod, ctx.orgGeneration);
    const attemptId = randomUUID();
    await redis.del(keys.settledSpend);
    expect(
      await reserveBudget(redis, ctx, {
        attemptId,
        estimatedCost: 2n,
        monthlyBudget: 10n,
        leaseTtlMs: 1000,
        hardDeadlineMs: Date.now() + 60_000,
      }),
    ).toEqual({ status: 'RECOVERY_REQUIRED' });
    expect(await redis.hget(keys.attemptState, attemptId)).toBeNull();
    expect(await redis.get(keys.resTotal)).toBe('0');
  });

  it('validates a whole expiry batch before it shifts any reservations', async () => {
    const keys = orgPeriodGenerationKeys(ctx.orgId, ctx.billingPeriod, ctx.orgGeneration);
    const first = randomUUID();
    const second = randomUUID();
    for (const attemptId of [first, second]) {
      await reserveBudget(redis, ctx, {
        attemptId,
        estimatedCost: 2n,
        monthlyBudget: 10n,
        leaseTtlMs: 1000,
        hardDeadlineMs: Date.now() + 60_000,
      });
    }
    await redis.zadd(keys.resExp, 0, first, 1, second);
    await redis.hdel(keys.resAmt, second);
    expect(await expireLeases(redis, ctx)).toEqual({
      status: 'RECOVERY_REQUIRED',
      expiredCount: 0,
    });
    expect(await redis.hget(keys.attemptState, first)).toBe('RESERVED_ACTIVE');
    expect(await redis.get(keys.resTotal)).toBe('4');
    expect(await redis.get(keys.expiredHoldTotal)).toBe('0');
    expect(await redis.zcard(keys.resExp)).toBe(2);
  });

  it('SW-2.4.5: marks org recovering and fails closed on ambiguous Redis result', async () => {
    const badRedis = {
      eval: (script: string, keyCount: number, ...args: string[]) => {
        if (keyCount === 13) throw new Error('ECONNRESET');
        return redis.eval(script, keyCount, ...args);
      },
    } as unknown as Redis;

    await expect(
      reserveBudget(badRedis, ctx, {
        attemptId: randomUUID(),
        estimatedCost: 100_000n,
        monthlyBudget: 1_000_000n,
        leaseTtlMs: 30_000,
        hardDeadlineMs: Date.now() + 60_000,
      }),
    ).rejects.toThrow(RedisGateError);

    const ctrl = orgPeriodControlKeys(ctx.orgId, ctx.billingPeriod);
    expect(await redis.get(ctrl.budgetGate)).toBe('recovering');

    const next = await reserveBudget(redis, ctx, {
      attemptId: randomUUID(),
      estimatedCost: 100_000n,
      monthlyBudget: 1_000_000n,
      leaseTtlMs: 30_000,
      hardDeadlineMs: Date.now() + 60_000,
    });
    expect(next.status).toBe('RECOVERY_REQUIRED');
  });
});
