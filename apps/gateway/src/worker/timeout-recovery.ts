import type pg from 'pg';
import type { Redis } from 'ioredis';
import { withTenant } from '../db/tenant.js';
import { orgPeriodControlKeys, orgPeriodGenerationKeys } from '../redis/keys.js';
import { LedgerAckError, persistAttemptAndAck } from './persistence-worker.js';

export interface TimeoutRecoveryOptions {
  orgId: string;
  teardownGraceMs?: number;
  batchSize?: number;
}

export interface TimeoutRecoveryResult {
  recoveredAttempts: number;
  recoveredRequests: number;
  ackFailures: number;
}

export async function recoverTimedOutAttempts(
  pgPool: pg.Pool,
  redis: Redis,
  { orgId, teardownGraceMs = 5_000, batchSize = 100 }: TimeoutRecoveryOptions,
): Promise<TimeoutRecoveryResult> {
  if (!Number.isSafeInteger(teardownGraceMs) || teardownGraceMs < 0) {
    throw new RangeError('Invalid teardown grace');
  }
  const limit = Math.max(1, Math.min(batchSize, 500));
  const result: TimeoutRecoveryResult = {
    recoveredAttempts: 0,
    recoveredRequests: 0,
    ackFailures: 0,
  };
  const attempts = await withTenant(pgPool, orgId, (client) =>
    client.query<{ attempt_id: string; request_id: string; billing_period: string }>(
      `SELECT attempt_id, request_id, billing_period
         FROM public.provider_attempts
        WHERE org_id = $1 AND status = 'reserved'
          AND hard_deadline_at + ($2 * interval '1 millisecond') <= clock_timestamp()
        ORDER BY hard_deadline_at, attempt_id
        LIMIT $3`,
      [orgId, teardownGraceMs, limit],
    ),
  );

  for (const attempt of attempts.rows) {
    const { attempt_id: attemptId, request_id: requestId, billing_period: billingPeriod } = attempt;
    const control = orgPeriodControlKeys(orgId, billingPeriod);
    const generation = await redis.get(control.activeGeneration).catch(() => null);
    if (generation) {
      const keys = orgPeriodGenerationKeys(orgId, billingPeriod, generation);
      if (await redis.hexists(keys.pendingSettle, attemptId).catch(() => 0)) continue;
    }

    try {
      await persistAttemptAndAck(
        {
          attemptId,
          requestId,
          orgId,
          billingPeriod,
          outcome: 'interrupted',
          tokensIn: null,
          tokensOut: null,
          durationMs: null,
          httpStatus: null,
          costStatus: 'estimated',
          actualCostMicrodollars: null,
        },
        { pgPool, redis },
      );
      result.recoveredAttempts++;
    } catch (error) {
      if (!(error instanceof LedgerAckError)) throw error;
      result.recoveredAttempts++;
      result.ackFailures++;
    }
  }

  result.recoveredRequests = await withTenant(pgPool, orgId, async (client) => {
    const updated = await client.query(
      `WITH stale AS (
         SELECT gr.request_id
           FROM public.gateway_requests gr
          WHERE gr.org_id = $1 AND gr.status = 'in_progress'
            AND gr.deadline_at + ($2 * interval '1 millisecond') <= clock_timestamp()
            AND NOT EXISTS (
              SELECT 1 FROM public.provider_attempts pa
               WHERE pa.org_id = gr.org_id AND pa.request_id = gr.request_id AND pa.status = 'reserved'
            )
          ORDER BY gr.deadline_at, gr.request_id
          LIMIT $3
          FOR UPDATE SKIP LOCKED
       )
       UPDATE public.gateway_requests gr
          SET status = 'interrupted',
              finalized_at = clock_timestamp(),
              error_code = 'GATEWAY_INTERRUPTED',
              attempt_count = (
                SELECT count(*)::int FROM public.provider_attempts pa
                 WHERE pa.org_id = gr.org_id AND pa.request_id = gr.request_id
              ),
              (final_provider, final_model) = (
                SELECT pa.provider, pa.model FROM public.provider_attempts pa
                 WHERE pa.org_id = gr.org_id AND pa.request_id = gr.request_id
                 ORDER BY pa.attempt_number DESC LIMIT 1
              ),
              http_status = (
                SELECT pa.http_status FROM public.provider_attempts pa
                 WHERE pa.org_id = gr.org_id AND pa.request_id = gr.request_id
                 ORDER BY pa.attempt_number DESC LIMIT 1
              )
         FROM stale
        WHERE gr.org_id = $1 AND gr.request_id = stale.request_id AND gr.status = 'in_progress'`,
      [orgId, teardownGraceMs, limit],
    );
    return updated.rowCount ?? 0;
  });
  return result;
}
