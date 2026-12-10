import type { Redis } from 'ioredis';
import type { Pool } from 'pg';
import { withTenant } from '../db/tenant.js';
import { orgPeriodControlKeys, orgPeriodGenerationKeys } from '../redis/keys.js';
import type { AccountingMetricsRegistry } from './metrics.js';

export interface ReconciliationResult {
  orgId: string;
  billingPeriod: string;
  generation: string | null;
  pgSettledMicrodollars: bigint;
  pgAdjustmentsMicrodollars: bigint;
  pgCanonicalTotalMicrodollars: bigint;
  redisSettledSpendMicrodollars: bigint;
  redisReservedTotalMicrodollars: bigint;
  redisExpiredHoldTotalMicrodollars: bigint;
  redisPendingTotalMicrodollars: bigint;
  driftMicrodollars: bigint;
  consistent: boolean;
  gateClosed: boolean;
  reason?: string;
}

/**
 * Reconciles canonical PostgreSQL settled costs + append-only adjustments against
 * Redis active generation counters for an org-period.
 * Never guesses or fabricates adjustments: on drift, closes the affected org-period
 * budget gate and records the exact drift.
 */
export async function reconcileOrgPeriod(
  pool: Pool,
  redis: Redis,
  orgId: string,
  billingPeriod: string,
  metrics?: AccountingMetricsRegistry,
  rebuilt = false,
): Promise<ReconciliationResult> {
  const control = orgPeriodControlKeys(orgId, billingPeriod);
  const generation = await redis.get(control.activeGeneration);

  const row = await withTenant(pool, orgId, async (client) => {
    const result = await client.query<{ settled: string; reserved: string; adjustments: string }>(
      `WITH attempts AS (
         SELECT attempt_id, status, effective_cost_microdollars, estimated_cost_microdollars
           FROM public.provider_attempts WHERE org_id = $1 AND billing_period = $2
       )
       SELECT
         COALESCE(SUM(effective_cost_microdollars) FILTER (WHERE status <> 'reserved'), 0)::text AS settled,
         COALESCE(SUM(estimated_cost_microdollars) FILTER (WHERE status = 'reserved'), 0)::text AS reserved,
         (
           SELECT COALESCE(SUM(adjustment.delta_microdollars), 0)::text
             FROM public.provider_cost_adjustments adjustment
             JOIN attempts USING (attempt_id)
            WHERE adjustment.org_id = $1
         ) AS adjustments
         FROM attempts`,
      [orgId, billingPeriod],
    );
    return result.rows[0]!;
  });
  const pgSettledMicrodollars = BigInt(row.settled);
  const pgAdjustmentsMicrodollars = BigInt(row.adjustments);
  const pgReservedMicrodollars = BigInt(row.reserved);

  const pgCanonicalTotalMicrodollars = pgSettledMicrodollars + pgAdjustmentsMicrodollars;
  const scope = `${orgId}:${billingPeriod}`;

  if (!generation) {
    await redis.set(control.budgetGate, 'recovering');
    metrics?.setAccountingGateState(scope, 'closed');
    metrics?.recordBudgetEquationDrift(orgId, billingPeriod, pgCanonicalTotalMicrodollars);
    return {
      orgId,
      billingPeriod,
      generation: null,
      pgSettledMicrodollars,
      pgAdjustmentsMicrodollars,
      pgCanonicalTotalMicrodollars,
      redisSettledSpendMicrodollars: 0n,
      redisReservedTotalMicrodollars: 0n,
      redisExpiredHoldTotalMicrodollars: 0n,
      redisPendingTotalMicrodollars: 0n,
      driftMicrodollars: pgCanonicalTotalMicrodollars,
      consistent: false,
      gateClosed: true,
      reason: 'MISSING_ACTIVE_GENERATION',
    };
  }

  const keys = orgPeriodGenerationKeys(orgId, billingPeriod, generation);
  const [settledRaw, resRaw, expiredRaw, pendingRaw] = await redis.mget(
    keys.settledSpend,
    keys.resTotal,
    keys.expiredHoldTotal,
    keys.pendingTotal,
  );

  const values = [settledRaw, resRaw, expiredRaw, pendingRaw];
  const valid = values.every(
    (value) => typeof value === 'string' && /^(0|[1-9]\d{0,14}|1000000000000000)$/.test(value),
  );
  const [settled = 0n, reserved = 0n, expired = 0n, pending = 0n] = valid
    ? values.map((value) => BigInt(value!))
    : [];
  const redisSettledSpendMicrodollars = settled;
  const redisReservedTotalMicrodollars = reserved;
  const redisExpiredHoldTotalMicrodollars = expired;
  const redisPendingTotalMicrodollars = pending;
  const driftMicrodollars = rebuilt
    ? settled + reserved + expired + pending - pgCanonicalTotalMicrodollars - pgReservedMicrodollars
    : settled - pgCanonicalTotalMicrodollars;
  const consistent =
    valid &&
    driftMicrodollars === 0n &&
    (!rebuilt ||
      (settled === pgCanonicalTotalMicrodollars &&
        expired === pgReservedMicrodollars &&
        pending === 0n &&
        reserved === 0n));

  metrics?.recordBudgetEquationDrift(orgId, billingPeriod, driftMicrodollars);
  metrics?.recordExpiredHoldTotal(orgId, billingPeriod, redisExpiredHoldTotalMicrodollars);

  let gateClosed = false;
  if (!consistent) {
    gateClosed =
      (await redis.eval(
        `if redis.call('GET', KEYS[1]) == ARGV[1] then
           redis.call('SET', KEYS[2], 'recovering')
           return 1
         end
         return 0`,
        2,
        control.activeGeneration,
        control.budgetGate,
        generation,
      )) === 1;
    if (gateClosed) metrics?.setAccountingGateState(scope, 'closed');
  }

  return {
    orgId,
    billingPeriod,
    generation,
    pgSettledMicrodollars,
    pgAdjustmentsMicrodollars,
    pgCanonicalTotalMicrodollars,
    redisSettledSpendMicrodollars,
    redisReservedTotalMicrodollars,
    redisExpiredHoldTotalMicrodollars,
    redisPendingTotalMicrodollars,
    driftMicrodollars,
    consistent,
    gateClosed,
    ...(consistent ? {} : { reason: valid ? 'BUDGET_DRIFT' : 'INVALID_COUNTER' }),
  };
}
