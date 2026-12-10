import type { Queue } from 'bullmq';
import type pg from 'pg';
import type { Redis } from 'ioredis';
import { z } from 'zod';
import { ATTEMPT_OUTCOMES } from '@switchyard/shared';
import { withTenant } from '../db/tenant.js';
import {
  GLOBAL_ADMISSION_GENERATION_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
} from '../redis/keys.js';
import {
  deterministicAttemptJobId,
  enqueueAttemptPersistence,
  persistAttemptAndAck,
  type AttemptPersistencePayload,
  type AttemptPersistenceResult,
} from './persistence-worker.js';

export interface OrphanSweeperOptions {
  orgId: string;
  billingPeriod: string;
  cursor?: string;
  batchSize?: number;
}

export interface OrphanSweeperResult {
  cursor: string;
  scanned: number;
  oldestPendingAgeMs: number;
  retriedFailedJobs: number;
  repairedAckFromPg: number;
  enqueuedMissingJobs: number;
  skippedActiveOrNotFound: number;
}

const pendingCompletion = z.object({
  ledgerOutcome: z.enum(ATTEMPT_OUTCOMES),
  completedAtMs: z.number().int().nonnegative().optional(),
  actualCost: z
    .string()
    .regex(/^(0|[1-9]\d{0,14}|1000000000000000)$/)
    .optional(),
  inputTokens: z.number().int().nonnegative().optional(),
  outputTokens: z.number().int().nonnegative().optional(),
  durationMs: z.number().int().nonnegative().optional(),
  httpStatus: z.number().int().min(100).max(599).optional(),
});

export function decodeCompletion(value: string) {
  try {
    const result = pendingCompletion.safeParse(JSON.parse(value));
    return result.success ? result.data : undefined;
  } catch {
    return undefined;
  }
}

/** Repairs one tenant-period page without enumerating the Redis keyspace. */
export async function sweepOrphanPendingSettlements(
  pgPool: pg.Pool,
  redis: Redis,
  queue: Queue<AttemptPersistencePayload, AttemptPersistenceResult>,
  { orgId, billingPeriod, cursor = '0', batchSize = 100 }: OrphanSweeperOptions,
): Promise<OrphanSweeperResult> {
  const result: OrphanSweeperResult = {
    cursor: '0',
    scanned: 0,
    oldestPendingAgeMs: 0,
    retriedFailedJobs: 0,
    repairedAckFromPg: 0,
    enqueuedMissingJobs: 0,
    skippedActiveOrNotFound: 0,
  };
  const control = orgPeriodControlKeys(orgId, billingPeriod);
  const [orgGeneration, globalGeneration] = await redis.mget(
    control.activeGeneration,
    GLOBAL_ADMISSION_GENERATION_KEY,
  );
  if (!orgGeneration || !globalGeneration) return result;

  const keys = orgPeriodGenerationKeys(orgId, billingPeriod, orgGeneration);
  const [nextCursor, entries] = await redis.hscan(
    keys.pendingSettle,
    cursor,
    'COUNT',
    Math.max(1, Math.min(batchSize, 100)),
  );
  result.cursor = nextCursor;
  for (let index = 0; index < entries.length; index += 2) {
    const attemptId = entries[index]!;
    result.scanned++;
    const completion = decodeCompletion(entries[index + 1]!);
    if (completion?.completedAtMs !== undefined) {
      result.oldestPendingAgeMs = Math.max(
        result.oldestPendingAgeMs,
        Date.now() - completion.completedAtMs,
      );
    }
    const job = await queue.getJob(deterministicAttemptJobId(attemptId));
    const jobState = await job?.getState();
    if (job && jobState === 'failed') {
      await job.retry();
      result.retriedFailedJobs++;
      continue;
    }
    if (jobState && jobState !== 'completed' && jobState !== 'unknown') {
      result.skippedActiveOrNotFound++;
      continue;
    }

    const row = await withTenant(pgPool, orgId, async (client) => {
      const { rows } = await client.query<{
        request_id: string;
        status: string;
        outcome: AttemptPersistencePayload['outcome'] | null;
        tokens_in: number | null;
        tokens_out: number | null;
        duration_ms: number | null;
        http_status: number | null;
        cost_status: 'estimated' | 'confirmed';
        actual_cost_microdollars: string | null;
      }>(
        `SELECT request_id, status, outcome, tokens_in, tokens_out, duration_ms, http_status,
                cost_status, actual_cost_microdollars::text
           FROM public.provider_attempts
          WHERE attempt_id = $1 AND org_id = $2 AND billing_period = $3`,
        [attemptId, orgId, billingPeriod],
      );
      return rows[0];
    });
    if (!row) {
      result.skippedActiveOrNotFound++;
      continue;
    }

    const identity = { attemptId, requestId: row.request_id, orgId, billingPeriod };
    if (row.status === 'settled' || row.status === 'interrupted') {
      await persistAttemptAndAck(
        {
          ...identity,
          outcome: row.outcome ?? 'interrupted',
          tokensIn: row.tokens_in,
          tokensOut: row.tokens_out,
          durationMs: row.duration_ms,
          httpStatus: row.http_status,
          actualCostMicrodollars: row.actual_cost_microdollars,
          costStatus: row.cost_status,
        },
        { pgPool, redis },
      );
      result.repairedAckFromPg++;
      continue;
    }

    if (!completion || row.status !== 'reserved') {
      result.skippedActiveOrNotFound++;
      continue;
    }
    if (job && jobState === 'completed') {
      await persistAttemptAndAck(job.data, { pgPool, redis });
      result.repairedAckFromPg++;
      continue;
    }
    await enqueueAttemptPersistence(queue, {
      ...identity,
      outcome: completion.ledgerOutcome,
      tokensIn: completion.inputTokens ?? null,
      tokensOut: completion.outputTokens ?? null,
      durationMs: completion.durationMs ?? null,
      httpStatus: completion.httpStatus ?? null,
      actualCostMicrodollars: completion.actualCost ?? null,
      costStatus: completion.actualCost === undefined ? 'estimated' : 'confirmed',
    });
    result.enqueuedMissingJobs++;
  }
  return result;
}
