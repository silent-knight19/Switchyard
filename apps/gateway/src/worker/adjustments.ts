import { guardLedgerWrite } from '../recovery/rebuild-lock.js';
import type pg from 'pg';
import type { Redis } from 'ioredis';
import { withTenant } from '../db/tenant.js';
import { deriveOrgPeriodAdvisoryLockKeys } from '../redis/hydration.js';
import { GLOBAL_ADMISSION_GATE_KEY, GLOBAL_ADMISSION_GENERATION_KEY } from '../redis/keys.js';
import { orgPeriodControlKeys, orgPeriodGenerationKeys } from '../redis/keys.js';

export type AdjustmentSource = 'provider_usage' | 'provider_invoice' | 'manual_review';

export interface CostAdjustmentInput {
  adjustmentId: string;
  attemptId: string;
  orgId: string;
  correctedCostMicrodollars: bigint;
  source: AdjustmentSource;
  sourceReference?: string | null;
}

export interface CostAdjustmentResult {
  status: 'applied' | 'duplicate';
  adjustmentId: string;
  attemptId: string;
  billingPeriod: string;
  previousCostMicrodollars: bigint;
  correctedCostMicrodollars: bigint;
  deltaMicrodollars: bigint;
  redisProjection: 'applied' | 'already_applied' | 'period_expired' | 'recovery_required';
}

export class AdjustmentAttemptNotTerminalError extends Error {
  public readonly code = 'ATTEMPT_NOT_TERMINAL';
  constructor(attemptId: string, status: string) {
    super(`Cannot adjust non-terminal attempt ${attemptId} (status=${status})`);
    this.name = 'AdjustmentAttemptNotTerminalError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class AdjustmentConflictError extends Error {
  public readonly code = 'ADJUSTMENT_REPLAY_CONFLICT';
  constructor(adjustmentId: string, reason: string) {
    super(`Conflicting replay for adjustment ${adjustmentId}: ${reason}`);
    this.name = 'AdjustmentConflictError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class AdjustmentAttemptNotFoundError extends Error {
  public readonly code = 'ATTEMPT_NOT_FOUND';
  constructor(attemptId: string) {
    super(`Provider attempt not found for adjustment: ${attemptId}`);
    this.name = 'AdjustmentAttemptNotFoundError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

const PROJECT_ADJUSTMENT_LUA = `
local gate = redis.call('GET', KEYS[3])
local global_gate = redis.call('GET', KEYS[5])
local run_id = string.match(redis.call('INFO', 'server'), 'run_id:([a-zA-Z0-9]+)')
local global_gen = redis.call('GET', KEYS[6])
if gate ~= 'ready' or global_gate ~= 'ready' or not global_gen or not run_id
   or string.match(global_gen, '^([^|]+)|') ~= run_id
   or redis.call('GET', KEYS[4]) ~= ARGV[3] then
  return 'recovery_required'
end
if redis.call('HEXISTS', KEYS[2], ARGV[1]) == 1 then
  return 'already_applied'
end

local value = redis.call('GET', KEYS[1])
local delta = tonumber(ARGV[2])
local balance = tonumber(value)
local maximum = 1000000000000000
if not balance or not delta or math.abs(delta) > maximum or balance < 0 or balance > maximum
   or balance + delta < 0 or balance + delta > maximum
   or redis.call('HGET', KEYS[7], ARGV[4]) ~= 'ACKED' then
  redis.call('SET', KEYS[3], 'recovering')
  return 'recovery_required'
end

redis.call('INCRBY', KEYS[1], delta)
redis.call('HSET', KEYS[2], ARGV[1], ARGV[2])
return 'applied'
`;

/**
 * Appends an immutable cost adjustment in PostgreSQL inside a serialized transaction,
 * handling idempotent and conflicting replays, then projects the delta to Redis
 * if the billing period's live keys are still active.
 */
export async function applyCostAdjustment(
  pgPool: pg.Pool,
  redis: Redis,
  input: CostAdjustmentInput,
): Promise<CostAdjustmentResult> {
  if (input.correctedCostMicrodollars < 0n) {
    throw new RangeError('correctedCostMicrodollars must be non-negative');
  }

  const committed = await withTenant(pgPool, input.orgId, async (client) => {
    await guardLedgerWrite(client);
    const periodResult = await client.query<{ billing_period: string }>(
      'SELECT billing_period FROM public.provider_attempts WHERE attempt_id = $1 AND org_id = $2',
      [input.attemptId, input.orgId],
    );
    const billingPeriod = periodResult.rows[0]?.billing_period;
    if (!billingPeriod) throw new AdjustmentAttemptNotFoundError(input.attemptId);
    await client.query(
      'SELECT pg_advisory_xact_lock($1::int, $2::int)',
      deriveOrgPeriodAdvisoryLockKeys(input.orgId, billingPeriod),
    );

    const attemptRes = await client.query<{
      status: string;
      billing_period: string;
      base_cost: string;
    }>(
      `SELECT status,
              billing_period,
              COALESCE(actual_cost_microdollars, estimated_cost_microdollars)::text AS base_cost
         FROM provider_attempts
        WHERE attempt_id = $1 AND org_id = $2
        FOR UPDATE`,
      [input.attemptId, input.orgId],
    );

    if (attemptRes.rows.length === 0) {
      throw new AdjustmentAttemptNotFoundError(input.attemptId);
    }

    const attempt = attemptRes.rows[0]!;
    if (attempt.status !== 'settled' && attempt.status !== 'interrupted') {
      throw new AdjustmentAttemptNotTerminalError(input.attemptId, attempt.status);
    }

    const existingRes = await client.query<{
      attempt_id: string;
      previous_cost_microdollars: string;
      corrected_cost_microdollars: string;
      delta_microdollars: string;
      source: string;
      source_reference: string | null;
    }>(
      `SELECT attempt_id,
              previous_cost_microdollars::text,
              corrected_cost_microdollars::text,
              delta_microdollars::text,
              source,
              source_reference
         FROM provider_cost_adjustments
        WHERE adjustment_id = $1 AND org_id = $2`,
      [input.adjustmentId, input.orgId],
    );

    if (existingRes.rows.length > 0) {
      const existing = existingRes.rows[0]!;
      const normRef = input.sourceReference ?? null;
      if (
        existing.attempt_id !== input.attemptId ||
        BigInt(existing.corrected_cost_microdollars) !== input.correctedCostMicrodollars ||
        existing.source !== input.source ||
        existing.source_reference !== normRef
      ) {
        throw new AdjustmentConflictError(
          input.adjustmentId,
          'payload differs from recorded adjustment',
        );
      }

      return {
        billingPeriod,
        previousCost: BigInt(existing.previous_cost_microdollars),
        delta: BigInt(existing.delta_microdollars),
        status: 'duplicate' as const,
      };
    } else {
      const sumRes = await client.query<{ adj_sum: string }>(
        `SELECT COALESCE(SUM(delta_microdollars), 0)::text AS adj_sum
           FROM provider_cost_adjustments
          WHERE attempt_id = $1 AND org_id = $2`,
        [input.attemptId, input.orgId],
      );

      const previousCost = BigInt(attempt.base_cost) + BigInt(sumRes.rows[0]!.adj_sum);
      const delta = input.correctedCostMicrodollars - previousCost;

      await client.query(
        `INSERT INTO provider_cost_adjustments (
           adjustment_id,
           attempt_id,
           org_id,
           previous_cost_microdollars,
           corrected_cost_microdollars,
           delta_microdollars,
           source,
           source_reference
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [
          input.adjustmentId,
          input.attemptId,
          input.orgId,
          previousCost.toString(),
          input.correctedCostMicrodollars.toString(),
          delta.toString(),
          input.source,
          input.sourceReference ?? null,
        ],
      );

      return { billingPeriod, previousCost, delta, status: 'applied' as const };
    }
  });
  const { billingPeriod, previousCost, delta, status } = committed;

  const control = orgPeriodControlKeys(input.orgId, billingPeriod);
  const generation = await redis.get(control.activeGeneration);
  let projectionRes: CostAdjustmentResult['redisProjection'] = 'period_expired';
  if (generation) {
    const keys = orgPeriodGenerationKeys(input.orgId, billingPeriod, generation);
    projectionRes = (await redis.eval(
      PROJECT_ADJUSTMENT_LUA,
      7,
      keys.settledSpend,
      keys.appliedAdjustments,
      control.budgetGate,
      control.activeGeneration,
      GLOBAL_ADMISSION_GATE_KEY,
      GLOBAL_ADMISSION_GENERATION_KEY,
      keys.attemptState,
      input.adjustmentId,
      delta.toString(),
      generation,
      input.attemptId,
    )) as CostAdjustmentResult['redisProjection'];
  }

  return {
    status,
    adjustmentId: input.adjustmentId,
    attemptId: input.attemptId,
    billingPeriod,
    previousCostMicrodollars: previousCost,
    correctedCostMicrodollars: input.correctedCostMicrodollars,
    deltaMicrodollars: delta,
    redisProjection: projectionRes,
  };
}
