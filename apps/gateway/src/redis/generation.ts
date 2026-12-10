import { randomUUID } from 'node:crypto';
import type { Redis } from 'ioredis';
import {
  allGenerationKeyNames,
  GLOBAL_ADMISSION_GENERATION_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
  RedisGateError,
} from './keys.js';

const MAX_REDIS_MICRODOLLARS = 1_000_000_000_000_000n;

function validateRedisAmount(amount: bigint): bigint {
  if (typeof amount !== 'bigint' || amount < 0n || amount > MAX_REDIS_MICRODOLLARS) {
    throw new RedisGateError('RECOVERY_REQUIRED', 'Amount is outside the Redis accounting range');
  }
  return amount;
}

export type SnapshotAttempt =
  | { attemptId: string; state: 'ACKED' }
  | {
      attemptId: string;
      state: 'LEASE_EXPIRED_HOLD';
      estimateMicrodollars: bigint;
      gatewayEpoch: bigint;
      hardDeadlineMs: number;
    }
  | {
      attemptId: string;
      state: 'RESERVED_ACTIVE';
      estimateMicrodollars: bigint;
      expiryMs: number;
      gatewayEpoch: bigint;
      hardDeadlineMs: number;
    }
  | {
      attemptId: string;
      state: 'PENDING_SETTLE';
      estimateMicrodollars: bigint;
      pendingMetadata: string;
    };

export interface SnapshotAdjustment {
  adjustmentId: string;
  deltaMicrodollars: bigint;
}

export interface OrgPeriodSnapshot {
  settledSpendMicrodollars: bigint;
  expiredHoldTotalMicrodollars: bigint;
  reservedTotalMicrodollars: bigint;
  pendingTotalMicrodollars: bigint;
  attempts: SnapshotAttempt[];
  appliedAdjustments: SnapshotAdjustment[];
}

const PUBLISH_GENERATION_LUA = `
local activeKey = KEYS[1]
local gateKey = KEYS[2]
local globalGenKey = KEYS[3]

local newGen = ARGV[1]
local expectedOldGen = ARGV[2]
local expectedGlobalGen = ARGV[3]

local currentGlobalGen = redis.call('GET', globalGenKey)
local runId = string.match(redis.call('INFO', 'server'), 'run_id:([a-zA-Z0-9]+)')
local expectedRunId = string.match(expectedGlobalGen, '^([^|]+)|')
if currentGlobalGen ~= expectedGlobalGen or runId == nil or runId ~= expectedRunId then
  return 0
end

local currentOldGen = redis.call('GET', activeKey)
if expectedOldGen == '' then
  if currentOldGen ~= false then
    return -1
  end
else
  if currentOldGen ~= expectedOldGen then
    return -1
  end
end

if redis.call('GET', gateKey) ~= 'recovering' then
  return -2
end

redis.call('MSET', activeKey, newGen, gateKey, 'ready')
return 1
`;

/**
 * Allocates a fresh generation ID that does not collide with the current active generation.
 */
export async function allocateNextGeneration(
  redis: Redis,
  orgId: string,
  billingPeriod: string,
): Promise<{ generation: string; previousGeneration: string | null }> {
  const control = orgPeriodControlKeys(orgId, billingPeriod);
  const previousGeneration = await redis.get(control.activeGeneration);

  let generation: string;
  do {
    generation = `gen-${randomUUID()}`;
  } while (generation === previousGeneration);

  return { generation, previousGeneration };
}

async function executePipeline(pipeline: ReturnType<Redis['pipeline']>): Promise<void> {
  const results = await pipeline.exec();
  if (results === null) {
    throw new Error('Redis did not confirm staged generation writes');
  }
  for (const [error] of results) {
    if (error) throw error;
  }
}

/**
 * Stages a new generation key family in bounded batches without mutating the active generation.
 */
export async function stageGeneration(
  redis: Redis,
  orgId: string,
  billingPeriod: string,
  generation: string,
  snapshot: OrgPeriodSnapshot,
  batchSize = 200,
): Promise<void> {
  if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > 200) {
    throw new RangeError('Generation batch size must be an integer from 1 to 200');
  }
  validateRedisAmount(snapshot.settledSpendMicrodollars);
  validateRedisAmount(snapshot.reservedTotalMicrodollars);
  validateRedisAmount(snapshot.expiredHoldTotalMicrodollars);
  validateRedisAmount(snapshot.pendingTotalMicrodollars);

  const keys = orgPeriodGenerationKeys(orgId, billingPeriod, generation);

  // Clean up any leftover keys for this newly allocated generation ID first
  const allKeys = allGenerationKeyNames(keys);
  await redis.unlink(...allKeys);

  // Set scalar totals
  const initPipe = redis.pipeline();
  initPipe.set(keys.settledSpend, snapshot.settledSpendMicrodollars.toString());
  initPipe.set(keys.resTotal, snapshot.reservedTotalMicrodollars.toString());
  initPipe.set(keys.expiredHoldTotal, snapshot.expiredHoldTotalMicrodollars.toString());
  initPipe.set(keys.pendingTotal, snapshot.pendingTotalMicrodollars.toString());
  await executePipeline(initPipe);

  // Write attempts in bounded batches
  for (let i = 0; i < snapshot.attempts.length; i += batchSize) {
    const chunk = snapshot.attempts.slice(i, i + batchSize);
    const pipe = redis.pipeline();
    for (const attempt of chunk) {
      pipe.hset(keys.attemptState, attempt.attemptId, attempt.state);
      if (attempt.state !== 'ACKED') {
        pipe.hset(
          keys.resAmt,
          attempt.attemptId,
          validateRedisAmount(attempt.estimateMicrodollars).toString(),
        );
      }
      if (attempt.state === 'LEASE_EXPIRED_HOLD' || attempt.state === 'RESERVED_ACTIVE') {
        pipe.hset(
          keys.resOwner,
          attempt.attemptId,
          `${attempt.gatewayEpoch}:${attempt.hardDeadlineMs}`,
        );
      }
      if (attempt.state === 'RESERVED_ACTIVE') {
        pipe.zadd(keys.resExp, attempt.expiryMs, attempt.attemptId);
      }
      if (attempt.state === 'PENDING_SETTLE') {
        pipe.hset(keys.pendingSettle, attempt.attemptId, attempt.pendingMetadata);
      }
    }
    await executePipeline(pipe);
  }

  // Write applied adjustments in bounded batches
  for (let i = 0; i < snapshot.appliedAdjustments.length; i += batchSize) {
    const chunk = snapshot.appliedAdjustments.slice(i, i + batchSize);
    const pipe = redis.pipeline();
    for (const adj of chunk) {
      pipe.hset(keys.appliedAdjustments, adj.adjustmentId, adj.deltaMicrodollars.toString());
    }
    await executePipeline(pipe);
  }
}

/**
 * Verifies staged generation totals and counts against the PostgreSQL snapshot.
 */
export async function verifyStagedGeneration(
  redis: Redis,
  orgId: string,
  billingPeriod: string,
  generation: string,
  snapshot: OrgPeriodSnapshot,
): Promise<void> {
  const keys = orgPeriodGenerationKeys(orgId, billingPeriod, generation);

  const [
    settledSpend,
    resTotal,
    expiredHoldTotal,
    pendingTotal,
    attemptCount,
    adjustmentCount,
    amountCount,
    ownerCount,
    leaseCount,
    pendingCount,
  ] = await Promise.all([
    redis.get(keys.settledSpend),
    redis.get(keys.resTotal),
    redis.get(keys.expiredHoldTotal),
    redis.get(keys.pendingTotal),
    redis.hlen(keys.attemptState),
    redis.hlen(keys.appliedAdjustments),
    redis.hlen(keys.resAmt),
    redis.hlen(keys.resOwner),
    redis.zcard(keys.resExp),
    redis.hlen(keys.pendingSettle),
  ]);

  if (settledSpend !== snapshot.settledSpendMicrodollars.toString()) {
    throw new Error(
      `Staged settled_spend mismatch: expected ${snapshot.settledSpendMicrodollars}, got ${settledSpend}`,
    );
  }
  if (resTotal !== snapshot.reservedTotalMicrodollars.toString()) {
    throw new Error(
      `Staged res_total mismatch: expected ${snapshot.reservedTotalMicrodollars}, got ${resTotal}`,
    );
  }
  if (expiredHoldTotal !== snapshot.expiredHoldTotalMicrodollars.toString()) {
    throw new Error(
      `Staged expired_hold_total mismatch: expected ${snapshot.expiredHoldTotalMicrodollars}, got ${expiredHoldTotal}`,
    );
  }
  if (pendingTotal !== snapshot.pendingTotalMicrodollars.toString()) {
    throw new Error(
      `Staged pending_total mismatch: expected ${snapshot.pendingTotalMicrodollars}, got ${pendingTotal}`,
    );
  }
  if (attemptCount !== snapshot.attempts.length) {
    throw new Error(
      `Staged attempt_state count mismatch: expected ${snapshot.attempts.length}, got ${attemptCount}`,
    );
  }
  if (
    amountCount !== snapshot.attempts.filter((attempt) => attempt.state !== 'ACKED').length ||
    ownerCount !==
      snapshot.attempts.filter(
        (attempt) => attempt.state === 'LEASE_EXPIRED_HOLD' || attempt.state === 'RESERVED_ACTIVE',
      ).length ||
    leaseCount !==
      snapshot.attempts.filter((attempt) => attempt.state === 'RESERVED_ACTIVE').length ||
    pendingCount !==
      snapshot.attempts.filter((attempt) => attempt.state === 'PENDING_SETTLE').length
  ) {
    throw new Error('Staged generation reservation count mismatch');
  }
  if (adjustmentCount !== snapshot.appliedAdjustments.length) {
    throw new Error(
      `Staged applied_adjustments count mismatch: expected ${snapshot.appliedAdjustments.length}, got ${adjustmentCount}`,
    );
  }
}

/**
 * Atomically switches the organization-period active generation pointer and sets budget_gate to ready,
 * provided the expected old generation and global admission generation still match.
 */
export async function publishGenerationAtomic(
  redis: Redis,
  orgId: string,
  billingPeriod: string,
  newGeneration: string,
  expectedOldGeneration: string | null,
  expectedGlobalGeneration: string,
): Promise<void> {
  const control = orgPeriodControlKeys(orgId, billingPeriod);
  const result = await redis.eval(
    PUBLISH_GENERATION_LUA,
    3,
    control.activeGeneration,
    control.budgetGate,
    GLOBAL_ADMISSION_GENERATION_KEY,
    newGeneration,
    expectedOldGeneration ?? '',
    expectedGlobalGeneration,
  );

  if (result === 1) return;
  if (result !== -1) {
    throw new RedisGateError(
      'RECOVERY_REQUIRED',
      'Recovery authority changed during staged generation publication',
    );
  }
  throw new RedisGateError(
    'RECOVERY_REQUIRED',
    'Concurrent organization generation change during staged generation publication',
  );
}

/**
 * Safely unlinks an old generation's keys after successful verification and publication.
 */
export async function cleanupGenerationKeys(
  redis: Redis,
  orgId: string,
  billingPeriod: string,
  generation: string,
): Promise<void> {
  const keys = orgPeriodGenerationKeys(orgId, billingPeriod, generation);
  await redis.unlink(...allGenerationKeyNames(keys));
}
