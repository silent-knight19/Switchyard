import type { Redis } from 'ioredis';
import type { Pool } from 'pg';
import { ACCOUNTING_REBUILD_LOCK_KEY, toPgBigintParam } from '../db/advisory-locks.js';
import { withTenant } from '../db/tenant.js';
import { deriveOrgPeriodAdvisoryLockKeys, hydrateOrgPeriod } from '../redis/hydration.js';
import {
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  GLOBAL_REBUILD_REQUEST_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
  RedisGateError,
} from '../redis/keys.js';
import { inspectRedisRunId, parseGlobalGeneration } from '../redis/safety.js';
import type { AccountingMetricsRegistry } from './metrics.js';
import { decodeCompletion } from '../worker/orphan-sweeper.js';
import { reconcileOrgPeriod } from './reconciliation.js';
import { guardLedgerWrite } from './rebuild-lock.js';

export interface GlobalRebuildOptions {
  pool: Pool;
  redis: Redis;
  billingPeriod: string;
  batchSize?: number;
  metrics?: AccountingMetricsRegistry;
}

export interface GlobalRebuildResult {
  globalGeneration: string;
  orgsHydrated: number;
  durationMs: number;
}

const REOPEN_GATE = `
local info = redis.call('INFO', 'server')
local run_id = string.match(info, 'run_id:([a-zA-Z0-9]+)')
if redis.call('GET', KEYS[1]) ~= 'recovering'
  or redis.call('GET', KEYS[2]) ~= ARGV[1]
  or redis.call('GET', KEYS[3]) ~= ARGV[2]
  or not run_id or run_id ~= ARGV[3] then
  return 0
end
redis.call('MSET', KEYS[1], 'ready', KEYS[3], '')
return 1
`;

export interface DirectDurableCompletionInput {
  pool: Pool;
  orgId: string;
  billingPeriod: string;
  attemptId: string;
  status: 'settled' | 'interrupted';
  outcome:
    | 'completed'
    | 'client_aborted'
    | 'pre_token_timeout'
    | 'pre_token_error'
    | 'mid_stream_error'
    | 'interrupted';
  actualCostMicrodollars: bigint | null;
  tokensIn?: number;
  tokensOut?: number;
  durationMs?: number;
  httpStatus?: number;
}

/** Commits the known result or retains the estimate when provider usage is uncertain. */
export async function persistDirectDurableCompletion(
  input: DirectDurableCompletionInput,
): Promise<{ updated: boolean }> {
  return persistDurableCompletion(input, false);
}

function persistDurableCompletion(input: DirectDurableCompletionInput, exclusiveRebuild: boolean) {
  return withTenant(input.pool, input.orgId, async (client) => {
    if (!exclusiveRebuild) await guardLedgerWrite(client);
    await client.query(
      'SELECT pg_advisory_xact_lock($1::int, $2::int)',
      deriveOrgPeriodAdvisoryLockKeys(input.orgId, input.billingPeriod),
    );
    const res = await client.query(
      `UPDATE public.provider_attempts
          SET status = $4, outcome = $5, actual_cost_microdollars = $6,
              cost_status = $7, settled_at = clock_timestamp(),
              tokens_in = $8, tokens_out = $9, duration_ms = $10, http_status = $11
        WHERE org_id = $1 AND billing_period = $2 AND attempt_id = $3 AND status = 'reserved'`,
      [
        input.orgId,
        input.billingPeriod,
        input.attemptId,
        input.status,
        input.outcome,
        input.actualCostMicrodollars?.toString() ?? null,
        input.actualCostMicrodollars === null ? 'estimated' : 'confirmed',
        input.tokensIn ?? null,
        input.tokensOut ?? null,
        input.durationMs ?? null,
        input.httpStatus ?? null,
      ],
    );
    return { updated: res.rowCount === 1 };
  });
}

async function listBillingPeriods(pool: Pool, orgId: string, billingPeriod: string, after: string) {
  const result = await withTenant(pool, orgId, (client) =>
    client.query<{ billing_period: string }>(
      `SELECT billing_period FROM (
         SELECT billing_period FROM public.provider_attempts WHERE org_id = $1
         UNION SELECT $2::text
       ) AS periods WHERE billing_period > $3 ORDER BY billing_period LIMIT 20`,
      [orgId, billingPeriod, after],
    ),
  );
  return result.rows.map((row) => row.billing_period);
}

async function persistKnownPending(
  pool: Pool,
  redis: Redis,
  orgId: string,
  billingPeriod: string,
): Promise<void> {
  const control = orgPeriodControlKeys(orgId, billingPeriod);
  const active = await redis.get(control.activeGeneration);
  if (!active) return;
  const keys = orgPeriodGenerationKeys(orgId, billingPeriod, active);
  if ((await redis.type(keys.pendingSettle)) !== 'hash') return;
  let cursor = '0';
  do {
    const [next, entries] = await redis.hscan(keys.pendingSettle, cursor, 'COUNT', 100);
    cursor = next;
    for (let index = 0; index < entries.length; index += 2) {
      const attemptId = entries[index]!;
      const completion = decodeCompletion(entries[index + 1]!);
      if (!completion || !/^[0-9a-f-]{36}$/i.test(attemptId)) continue;
      const interrupted = completion.ledgerOutcome === 'interrupted';
      await persistDurableCompletion(
        {
          pool,
          orgId,
          billingPeriod,
          attemptId,
          status: interrupted ? 'interrupted' : 'settled',
          outcome: completion.ledgerOutcome,
          actualCostMicrodollars:
            interrupted || completion.actualCost === undefined
              ? null
              : BigInt(completion.actualCost),
          ...(completion.inputTokens === undefined ? {} : { tokensIn: completion.inputTokens }),
          ...(completion.outputTokens === undefined ? {} : { tokensOut: completion.outputTokens }),
          ...(completion.durationMs === undefined ? {} : { durationMs: completion.durationMs }),
          ...(completion.httpStatus === undefined ? {} : { httpStatus: completion.httpStatus }),
        },
        true,
      );
    }
  } while (cursor !== '0');
}

/** Rebuilds only on a request published by the drained Gateway. */
export async function runGlobalStagedRebuild({
  pool,
  redis,
  billingPeriod,
  batchSize = 20,
  metrics,
}: GlobalRebuildOptions): Promise<GlobalRebuildResult | null> {
  const [gate, globalGeneration, request] = await redis.mget(
    GLOBAL_ADMISSION_GATE_KEY,
    GLOBAL_ADMISSION_GENERATION_KEY,
    GLOBAL_REBUILD_REQUEST_KEY,
  );
  if (gate !== 'recovering' || !request || !globalGeneration) return null;
  const parsed = parseGlobalGeneration(globalGeneration);
  if (!parsed || parsed.runId !== (await inspectRedisRunId(redis))) return null;

  const client = await pool.connect();
  const lockKey = toPgBigintParam(ACCOUNTING_REBUILD_LOCK_KEY);
  let locked = false;
  let reusable = false;
  const start = Date.now();
  try {
    const lock = await client.query<{ locked: boolean }>(
      'SELECT pg_catalog.pg_try_advisory_lock($1::bigint) AS locked',
      [lockKey],
    );
    locked = lock.rows[0]?.locked === true;
    if (!locked) {
      reusable = true;
      return null;
    }
    if ((await redis.get(GLOBAL_REBUILD_REQUEST_KEY)) !== request) return null;
    metrics?.setAccountingGateState('global', 'recovering');

    let orgsHydrated = 0;
    let afterOrgId: string | null = null;
    while (true) {
      const page: { org_id: string }[] = (
        await client.query<{ org_id: string }>(
          'SELECT org_id FROM app_private.list_active_org_ids($1, $2)',
          [afterOrgId, Math.max(1, Math.min(batchSize, 100))],
        )
      ).rows;
      if (page.length === 0) break;
      for (const { org_id: orgId } of page) {
        let afterPeriod = '';
        while (true) {
          const periods = await listBillingPeriods(pool, orgId, billingPeriod, afterPeriod);
          if (periods.length === 0) break;
          for (const period of periods) {
            if ((await redis.get(GLOBAL_REBUILD_REQUEST_KEY)) !== request) {
              throw new RedisGateError('FENCED', 'The rebuild request changed');
            }
            await persistKnownPending(pool, redis, orgId, period);
            await hydrateOrgPeriod({
              pool,
              redis,
              orgId,
              billingPeriod: period,
              expectedGlobalGeneration: globalGeneration,
            });
            const verification = await reconcileOrgPeriod(
              pool,
              redis,
              orgId,
              period,
              metrics,
              true,
            );
            if (!verification.consistent)
              throw new RedisGateError(
                'RECOVERY_REQUIRED',
                'Rebuilt ledger did not match PostgreSQL',
              );
            metrics?.setAccountingGateState(`${orgId}:${period}`, 'ready');
            afterPeriod = period;
          }
        }
        orgsHydrated++;
        afterOrgId = orgId;
      }
    }

    const reopened = await redis.eval(
      REOPEN_GATE,
      3,
      GLOBAL_ADMISSION_GATE_KEY,
      GLOBAL_ADMISSION_GENERATION_KEY,
      GLOBAL_REBUILD_REQUEST_KEY,
      globalGeneration,
      request,
      parsed.runId,
    );
    if (reopened !== 1)
      throw new RedisGateError('FENCED', 'The rebuild request changed before publication');
    const durationMs = Date.now() - start;
    metrics?.setAccountingGateState('global', 'ready');
    metrics?.recordRecoveryDurationMs(durationMs);
    return { globalGeneration, orgsHydrated, durationMs };
  } catch (error) {
    metrics?.incrementRecoveryFailure('GLOBAL_REBUILD_FAILED');
    throw error;
  } finally {
    if (locked) {
      const result = await client
        .query<{ unlocked: boolean }>(
          'SELECT pg_catalog.pg_advisory_unlock($1::bigint) AS unlocked',
          [lockKey],
        )
        .catch(() => null);
      reusable = result?.rows[0]?.unlocked === true;
    }
    client.release(!reusable);
  }
}
