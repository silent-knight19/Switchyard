import { createHash } from 'node:crypto';
import type { Redis } from 'ioredis';
import type pg from 'pg';
import {
  allocateNextGeneration,
  cleanupGenerationKeys,
  type OrgPeriodSnapshot,
  publishGenerationAtomic,
  type SnapshotAdjustment,
  type SnapshotAttempt,
  stageGeneration,
  verifyStagedGeneration,
} from './generation.js';
import {
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
  RedisGateError,
  validateBillingPeriod,
  validateGenerationId,
  validateOrgId,
} from './keys.js';

export interface HydrateOrgPeriodOptions {
  pool: pg.Pool;
  redis: Redis;
  orgId: string;
  billingPeriod: string;
  expectedGlobalGeneration: string;
  batchSize?: number;
}

export interface HydrateOrgPeriodResult {
  generation: string;
  previousGeneration: string | null;
  snapshot: OrgPeriodSnapshot | null;
}

/**
 * Derives a deterministic pair of signed 32-bit integers for pg_advisory_lock(int, int)
 * scoped to (orgId, billingPeriod).
 */
export function deriveOrgPeriodAdvisoryLockKeys(
  orgId: string,
  billingPeriod: string,
): [number, number] {
  const normalizedOrg = validateOrgId(orgId);
  const normalizedPeriod = validateBillingPeriod(billingPeriod);
  const digest = createHash('sha256')
    .update(`orgPeriod:${normalizedOrg}:${normalizedPeriod}`)
    .digest();
  return [digest.readInt32BE(0), digest.readInt32BE(4)];
}

/**
 * Reads a consistent PostgreSQL snapshot for (orgId, billingPeriod) under RLS.
 */
async function readOrgPeriodSnapshot(
  client: pg.PoolClient,
  orgId: string,
  billingPeriod: string,
): Promise<OrgPeriodSnapshot> {
  await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
  try {
    await client.query(`SELECT set_config('app.current_org_id', $1, true)`, [orgId]);

    const attemptsResult = await client.query<{
      attempt_id: string;
      status: string;
      gateway_epoch: string;
      hard_deadline_at: Date;
      estimated_cost_microdollars: string;
      effective_cost_microdollars: string;
    }>(
      `SELECT attempt_id, status, gateway_epoch::text, hard_deadline_at,
              estimated_cost_microdollars::text, effective_cost_microdollars::text
       FROM provider_attempts
       WHERE org_id = $1 AND billing_period = $2
       ORDER BY created_at ASC, attempt_id ASC`,
      [orgId, billingPeriod],
    );

    const adjustmentsResult = await client.query<{
      adjustment_id: string;
      delta_microdollars: string;
    }>(
      `SELECT pca.adjustment_id, pca.delta_microdollars::text
       FROM provider_cost_adjustments pca
       INNER JOIN provider_attempts pa
         ON pa.attempt_id = pca.attempt_id AND pa.org_id = pca.org_id
       WHERE pca.org_id = $1 AND pa.billing_period = $2
       ORDER BY pca.created_at ASC, pca.adjustment_id ASC`,
      [orgId, billingPeriod],
    );

    await client.query('COMMIT');

    let settledSpendMicrodollars = 0n;
    let expiredHoldTotalMicrodollars = 0n;
    const attempts: SnapshotAttempt[] = [];

    for (const row of attemptsResult.rows) {
      if (row.status === 'reserved') {
        // Reconstruct still-reserved attempts as conservative expired holds during hydration
        const estimate = BigInt(row.estimated_cost_microdollars);
        expiredHoldTotalMicrodollars += estimate;
        attempts.push({
          attemptId: row.attempt_id,
          state: 'LEASE_EXPIRED_HOLD',
          estimateMicrodollars: estimate,
          gatewayEpoch: BigInt(row.gateway_epoch),
          hardDeadlineMs: row.hard_deadline_at.getTime(),
        });
      } else {
        settledSpendMicrodollars += BigInt(row.effective_cost_microdollars);
        attempts.push({
          attemptId: row.attempt_id,
          state: 'ACKED',
        });
      }
    }

    const appliedAdjustments: SnapshotAdjustment[] = [];
    for (const adj of adjustmentsResult.rows) {
      const delta = BigInt(adj.delta_microdollars);
      settledSpendMicrodollars += delta;
      appliedAdjustments.push({
        adjustmentId: adj.adjustment_id,
        deltaMicrodollars: delta,
      });
    }

    return {
      settledSpendMicrodollars,
      expiredHoldTotalMicrodollars,
      reservedTotalMicrodollars: 0n,
      pendingTotalMicrodollars: 0n,
      attempts,
      appliedAdjustments,
    };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  }
}

/**
 * Lock-serialized organization-period hydration:
 * 1. Acquires a pinned PostgreSQL connection and session-level advisory lock.
 * 2. Marks the org-period budget_gate as recovering.
 * 3. Reads a consistent PostgreSQL snapshot.
 * 4. Stages, verifies, and atomically publishes a new Redis generation.
 * 5. Cleans up the previous generation and releases the advisory lock.
 */
export async function hydrateOrgPeriod(
  options: HydrateOrgPeriodOptions,
): Promise<HydrateOrgPeriodResult> {
  const orgId = validateOrgId(options.orgId);
  const billingPeriod = validateBillingPeriod(options.billingPeriod);
  const [lockKey1, lockKey2] = deriveOrgPeriodAdvisoryLockKeys(orgId, billingPeriod);

  const client = await options.pool.connect();
  let lockAcquired = false;
  let connectionReusable = false;

  try {
    await client.query('SELECT pg_advisory_lock($1, $2)', [lockKey1, lockKey2]);
    lockAcquired = true;

    const control = orgPeriodControlKeys(orgId, billingPeriod);
    const [active, localGate, globalGate, globalGeneration] = await options.redis.mget(
      control.activeGeneration,
      control.budgetGate,
      GLOBAL_ADMISSION_GATE_KEY,
      GLOBAL_ADMISSION_GENERATION_KEY,
    );
    if (
      globalGeneration !== options.expectedGlobalGeneration ||
      (globalGate !== 'ready' && globalGate !== 'recovering')
    ) {
      throw new RedisGateError('RECOVERY_REQUIRED', 'Global generation changed before hydration');
    }
    if (active && localGate === 'ready' && globalGate === 'ready') {
      const keys = orgPeriodGenerationKeys(orgId, billingPeriod, validateGenerationId(active));
      const totalsExist = await options.redis.exists(
        keys.settledSpend,
        keys.resTotal,
        keys.expiredHoldTotal,
        keys.pendingTotal,
      );
      if (totalsExist !== 4) {
        throw new RedisGateError('RECOVERY_REQUIRED', 'Ready generation has missing counters');
      }
      return { generation: active, previousGeneration: null, snapshot: null };
    }
    if (active && globalGate === 'ready') {
      throw new RedisGateError(
        'RECOVERY_REQUIRED',
        'Existing generation requires coordinated recovery',
      );
    }
    await options.redis.set(control.budgetGate, 'recovering');

    const snapshot = await readOrgPeriodSnapshot(client, orgId, billingPeriod);
    const { generation, previousGeneration } = await allocateNextGeneration(
      options.redis,
      orgId,
      billingPeriod,
    );

    await stageGeneration(
      options.redis,
      orgId,
      billingPeriod,
      generation,
      snapshot,
      options.batchSize,
    );

    await verifyStagedGeneration(options.redis, orgId, billingPeriod, generation, snapshot);

    await publishGenerationAtomic(
      options.redis,
      orgId,
      billingPeriod,
      generation,
      previousGeneration,
      options.expectedGlobalGeneration,
    );

    if (previousGeneration) {
      await cleanupGenerationKeys(options.redis, orgId, billingPeriod, previousGeneration);
    }

    return {
      generation,
      previousGeneration,
      snapshot,
    };
  } finally {
    if (lockAcquired) {
      try {
        const result = await client.query<{ unlocked: boolean }>(
          'SELECT pg_advisory_unlock($1, $2) AS unlocked',
          [lockKey1, lockKey2],
        );
        connectionReusable = result.rows[0]?.unlocked === true;
      } catch {
        // An uncertain session lock must never return to the pool.
      }
    }
    client.release(!connectionReusable);
  }
}
