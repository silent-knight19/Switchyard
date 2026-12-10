import { guardLedgerWrite } from '../recovery/rebuild-lock.js';
import { Queue, Worker, type ConnectionOptions, type Job } from 'bullmq';
import type pg from 'pg';
import type { Redis } from 'ioredis';
import { z } from 'zod';
import { ATTEMPT_OUTCOMES } from '@switchyard/shared';
import { withTenant } from '../db/tenant.js';
import { deriveOrgPeriodAdvisoryLockKeys } from '../redis/hydration.js';
import { ackLedger } from '../lua/accounting.js';
import { GLOBAL_ADMISSION_GENERATION_KEY, orgPeriodControlKeys } from '../redis/keys.js';

export const ATTEMPT_PERSISTENCE_QUEUE_NAME = 'switchyard-attempt-persistence';
export const DEFAULT_WORKER_CONCURRENCY = 5;
export const MAX_WORKER_CONCURRENCY = 50;

export type PersistenceAttemptOutcome = (typeof ATTEMPT_OUTCOMES)[number];
export type CostStatus = 'estimated' | 'confirmed';

const nullableCount = z.number().int().min(0).max(2_147_483_647).nullable();
const jobPayloadSchema = z
  .object({
    attemptId: z.uuid(),
    requestId: z.uuid(),
    orgId: z.uuid(),
    billingPeriod: z.string().regex(/^\d{4}-(0[1-9]|1[0-2])$/),
    outcome: z.enum(ATTEMPT_OUTCOMES),
    tokensIn: nullableCount,
    tokensOut: nullableCount,
    durationMs: nullableCount,
    httpStatus: z.number().int().min(100).max(599).nullable(),
    actualCostMicrodollars: z
      .string()
      .regex(/^(0|[1-9]\d{0,18})$/)
      .nullable(),
    costStatus: z.enum(['estimated', 'confirmed']),
    orgGeneration: z
      .string()
      .regex(/^[a-zA-Z0-9_-]{1,64}$/)
      .optional(),
    globalGeneration: z
      .string()
      .regex(/^[a-zA-Z0-9]+[|][1-9]\d{0,18}$/)
      .optional(),
  })
  .strict();

export interface AttemptPersistencePayload {
  attemptId: string;
  requestId: string;
  orgId: string;
  billingPeriod: string;
  outcome: PersistenceAttemptOutcome;
  tokensIn: number | null;
  tokensOut: number | null;
  durationMs: number | null;
  httpStatus: number | null;
  actualCostMicrodollars: string | null;
  costStatus: CostStatus;
  orgGeneration?: string;
  globalGeneration?: string;
}

export interface AttemptPersistenceResult {
  attemptId: string;
  status: 'acked' | 'already_acked';
  effectiveCostMicrodollars: string;
}

export class InvalidPersistencePayloadError extends Error {
  public readonly code = 'INVALID_PERSISTENCE_PAYLOAD';
  constructor(message: string) {
    super(message);
    this.name = 'InvalidPersistencePayloadError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class AttemptNotFoundError extends Error {
  public readonly code = 'ATTEMPT_NOT_FOUND';
  constructor(attemptId: string) {
    super(`Provider attempt not found: ${attemptId}`);
    this.name = 'AttemptNotFoundError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class LedgerAckError extends Error {
  public readonly code = 'LEDGER_ACK_FAILED';
  constructor(message: string) {
    super(message);
    this.name = 'LedgerAckError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export function deterministicAttemptJobId(attemptId: string): string {
  return `attempt_${attemptId}`;
}

export function assertSafePersistencePayload(
  payload: unknown,
): asserts payload is AttemptPersistencePayload {
  const checked = jobPayloadSchema.safeParse(payload);
  if (!checked.success) {
    throw new InvalidPersistencePayloadError('Payload does not match the allowlisted job schema');
  }
  const validated = checked.data;
  if (
    (validated.costStatus === 'confirmed') !== (validated.actualCostMicrodollars !== null) ||
    (validated.actualCostMicrodollars !== null &&
      BigInt(validated.actualCostMicrodollars) > 9223372036854775807n)
  ) {
    throw new InvalidPersistencePayloadError('Invalid job cost status or cost range');
  }
}

export interface PersistAttemptOptions {
  pgPool: pg.Pool;
  redis: Redis;
}

/**
 * Persists a terminal provider attempt in PostgreSQL under a row lock,
 * preserving immutable terminal base cost, then ACKs the Redis ledger
 * using the committed canonical effective cost.
 */
export async function persistAttemptAndAck(
  payload: AttemptPersistencePayload,
  { pgPool, redis }: PersistAttemptOptions,
): Promise<AttemptPersistenceResult> {
  assertSafePersistencePayload(payload);

  const effectiveCostMicrodollars = await withTenant(pgPool, payload.orgId, async (client) => {
    await guardLedgerWrite(client);
    await client.query(
      'SELECT pg_advisory_xact_lock($1::int, $2::int)',
      deriveOrgPeriodAdvisoryLockKeys(payload.orgId, payload.billingPeriod),
    );
    const lockRes = await client.query<{
      status: string;
      effective_cost_microdollars: string;
    }>(
      `SELECT status, effective_cost_microdollars::text
         FROM public.provider_attempts
        WHERE attempt_id = $1 AND org_id = $2 AND request_id = $3 AND billing_period = $4
        FOR UPDATE`,
      [payload.attemptId, payload.orgId, payload.requestId, payload.billingPeriod],
    );

    const existing = lockRes.rows[0];
    if (!existing) throw new AttemptNotFoundError(payload.attemptId);
    if (existing.status === 'settled' || existing.status === 'interrupted') {
      return existing.effective_cost_microdollars;
    }

    const updated = await client.query<{ effective_cost_microdollars: string }>(
      `UPDATE public.provider_attempts
          SET status = $1,
              outcome = $2,
              tokens_in = $3,
              tokens_out = $4,
              duration_ms = $5,
              http_status = $6,
              actual_cost_microdollars = $7,
              cost_status = $8,
              settled_at = clock_timestamp()
        WHERE attempt_id = $9 AND org_id = $10 AND status = 'reserved'
        RETURNING effective_cost_microdollars::text`,
      [
        payload.outcome === 'interrupted' ? 'interrupted' : 'settled',
        payload.outcome,
        payload.tokensIn,
        payload.tokensOut,
        payload.durationMs,
        payload.httpStatus,
        payload.actualCostMicrodollars,
        payload.costStatus,
        payload.attemptId,
        payload.orgId,
      ],
    );
    return updated.rows[0]!.effective_cost_microdollars;
  });

  try {
    // Post-commit Redis ACK using committed canonical effective cost
    const ctrlKeys = orgPeriodControlKeys(payload.orgId, payload.billingPeriod);
    const [orgGeneration, globalGeneration] = await redis.mget(
      ctrlKeys.activeGeneration,
      GLOBAL_ADMISSION_GENERATION_KEY,
    );
    if (!orgGeneration || !globalGeneration) throw new LedgerAckError('Redis generation missing');

    const ackRes = await ackLedger(
      redis,
      {
        orgId: payload.orgId,
        billingPeriod: payload.billingPeriod,
        orgGeneration,
        globalGeneration,
      },
      {
        attemptId: payload.attemptId,
        committedCost: BigInt(effectiveCostMicrodollars),
      },
    );

    if (ackRes.status !== 'ACKED' && ackRes.status !== 'NOOP') {
      throw new LedgerAckError(
        `Unexpected ackLedger status ${ackRes.status} for attempt ${payload.attemptId}`,
      );
    }

    return {
      attemptId: payload.attemptId,
      status: ackRes.status === 'NOOP' ? 'already_acked' : 'acked',
      effectiveCostMicrodollars,
    };
  } catch (error) {
    if (error instanceof LedgerAckError) throw error;
    throw new LedgerAckError(
      'PostgreSQL committed but Redis acknowledgement could not be verified',
    );
  }
}

export async function enqueueAttemptPersistence(
  queue: Queue<AttemptPersistencePayload, AttemptPersistenceResult>,
  payload: AttemptPersistencePayload,
): Promise<Job<AttemptPersistencePayload, AttemptPersistenceResult>> {
  assertSafePersistencePayload(payload);
  const jobId = deterministicAttemptJobId(payload.attemptId);

  const existing = await queue.getJob(jobId);
  if (existing) {
    const state = await existing.getState();
    if (state === 'failed') {
      await existing.retry();
    }
    return existing;
  }

  return queue.add('persist_attempt', payload, {
    jobId,
    attempts: 5,
    backoff: { type: 'exponential', delay: 500 },
    removeOnComplete: { count: 1000 },
    removeOnFail: false,
  });
}

export function createAttemptPersistenceQueue(connection: ConnectionOptions) {
  return new Queue<AttemptPersistencePayload, AttemptPersistenceResult>(
    ATTEMPT_PERSISTENCE_QUEUE_NAME,
    { connection },
  );
}

export interface CreatePersistenceWorkerOptions {
  connection: ConnectionOptions;
  pgPool: pg.Pool;
  redis: Redis;
  queueName?: string;
  concurrency?: number;
}

export function createAttemptPersistenceWorker(
  options: CreatePersistenceWorkerOptions,
): Worker<AttemptPersistencePayload, AttemptPersistenceResult> {
  const concurrency = Math.max(
    1,
    Math.min(options.concurrency ?? DEFAULT_WORKER_CONCURRENCY, MAX_WORKER_CONCURRENCY),
  );

  return new Worker<AttemptPersistencePayload, AttemptPersistenceResult>(
    options.queueName ?? ATTEMPT_PERSISTENCE_QUEUE_NAME,
    async (job) => {
      return persistAttemptAndAck(job.data, {
        pgPool: options.pgPool,
        redis: options.redis,
      });
    },
    {
      connection: options.connection,
      concurrency,
    },
  );
}
