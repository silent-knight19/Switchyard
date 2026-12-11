import type pg from 'pg';
import { withTenant } from './tenant.js';

export type LogicalRequestStatus =
  'in_progress' | 'completed' | 'failed' | 'client_aborted' | 'interrupted';

export type TerminalLogicalRequestStatus = Exclude<LogicalRequestStatus, 'in_progress'>;

export type CacheStatus = 'miss' | 'exact_hit' | 'semantic_hit' | 'bypass';

export interface LogicalRequestRecord {
  requestId: string;
  orgId: string;
  virtualKeyId: string;
  gatewayInstanceId: string;
  gatewayEpoch: bigint;
  requestedModel: string;
  billingPeriod: string;
  status: LogicalRequestStatus;
  finalProvider: string | null;
  finalModel: string | null;
  attemptCount: number;
  cacheStatus: CacheStatus;
  httpStatus: number | null;
  ttftMs: number | null;
  totalLatencyMs: number | null;
  piiRedactedCount: number;
  errorCode: string | null;
  admittedAt: Date;
  deadlineAt: Date;
  createdAt: Date;
  finalizedAt: Date | null;
}

export interface AdmitLogicalRequestInput {
  requestId: string;
  orgId: string;
  virtualKeyId: string;
  gatewayInstanceId: string;
  gatewayEpoch: bigint;
  requestedModel: string;
  cacheStatus?: CacheStatus;
  piiRedactedCount?: number;
  deadlineAt: Date;
}

export interface FinalizeLogicalRequestInput {
  requestId: string;
  orgId: string;
  status: TerminalLogicalRequestStatus;
  cacheStatus?: CacheStatus;
  finalProvider?: string | null;
  finalModel?: string | null;
  attemptCount?: number;
  httpStatus?: number | null;
  ttftMs?: number | null;
  totalLatencyMs?: number | null;
  errorCode?: string | null;
}

export interface FinalizeLogicalRequestResult {
  /** True if this call transitioned the row from in_progress to terminal. */
  transitioned: boolean;
  /** True if the row was already in the same terminal status (idempotent). */
  idempotent: boolean;
  request: LogicalRequestRecord;
}

export class LogicalRequestNotFoundError extends Error {
  constructor(requestId: string) {
    super(`Logical request ${requestId} not found`);
    this.name = 'LogicalRequestNotFoundError';
  }
}

export class LogicalRequestTerminalConflictError extends Error {
  public readonly existingStatus: LogicalRequestStatus;
  public readonly requestedStatus: TerminalLogicalRequestStatus;

  constructor(
    requestId: string,
    existingStatus: LogicalRequestStatus,
    requestedStatus: TerminalLogicalRequestStatus,
  ) {
    super(
      `Cannot finalize logical request ${requestId} as ${requestedStatus}: already terminal (${existingStatus})`,
    );
    this.name = 'LogicalRequestTerminalConflictError';
    this.existingStatus = existingStatus;
    this.requestedStatus = requestedStatus;
  }
}

interface GatewayRequestRow {
  request_id: string;
  org_id: string;
  virtual_key_id: string;
  gateway_instance_id: string;
  gateway_epoch: string;
  requested_model: string;
  billing_period: string;
  status: LogicalRequestStatus;
  final_provider: string | null;
  final_model: string | null;
  attempt_count: number;
  cache_status: CacheStatus;
  http_status: number | null;
  ttft_ms: number | null;
  total_latency_ms: number | null;
  pii_redacted_count: number;
  error_code: string | null;
  admitted_at: Date;
  deadline_at: Date;
  created_at: Date;
  finalized_at: Date | null;
}

function mapRow(row: GatewayRequestRow): LogicalRequestRecord {
  return {
    requestId: row.request_id,
    orgId: row.org_id,
    virtualKeyId: row.virtual_key_id,
    gatewayInstanceId: row.gateway_instance_id,
    gatewayEpoch: BigInt(row.gateway_epoch),
    requestedModel: row.requested_model,
    billingPeriod: row.billing_period,
    status: row.status,
    finalProvider: row.final_provider,
    finalModel: row.final_model,
    attemptCount: row.attempt_count,
    cacheStatus: row.cache_status,
    httpStatus: row.http_status,
    ttftMs: row.ttft_ms,
    totalLatencyMs: row.total_latency_ms,
    piiRedactedCount: row.pii_redacted_count,
    errorCode: row.error_code,
    admittedAt: row.admitted_at,
    deadlineAt: row.deadline_at,
    createdAt: row.created_at,
    finalizedAt: row.finalized_at,
  };
}

const RETURNING_COLUMNS = `
  request_id,
  org_id,
  virtual_key_id,
  gateway_instance_id,
  gateway_epoch::text AS gateway_epoch,
  requested_model,
  billing_period,
  status,
  final_provider,
  final_model,
  attempt_count,
  cache_status,
  http_status,
  ttft_ms,
  total_latency_ms,
  pii_redacted_count,
  error_code,
  admitted_at,
  deadline_at,
  created_at,
  finalized_at
`;

/**
 * Admits a logical request in PostgreSQL using the database clock for `admitted_at`
 * and deriving the immutable UTC `billing_period` (`YYYY-MM`) from that timestamp.
 */
export async function admitLogicalRequest(
  pool: pg.Pool,
  input: AdmitLogicalRequestInput,
): Promise<LogicalRequestRecord> {
  return withTenant(pool, input.orgId, async (client) => {
    const result = await client.query<GatewayRequestRow>(
      `
      WITH admitted AS (
        SELECT clock_timestamp() AS ts
      )
      INSERT INTO gateway_requests (
        request_id,
        org_id,
        virtual_key_id,
        gateway_instance_id,
        gateway_epoch,
        requested_model,
        billing_period,
        status,
        cache_status,
        pii_redacted_count,
        admitted_at,
        deadline_at,
        created_at
      )
      SELECT
        $1::uuid,
        $2::uuid,
        $3::uuid,
        $4::uuid,
        $5::bigint,
        $6::text,
        to_char(admitted.ts AT TIME ZONE 'UTC', 'YYYY-MM'),
        'in_progress',
        $7::text,
        $8::int,
        admitted.ts,
        $9::timestamptz,
        admitted.ts
      FROM admitted
      RETURNING ${RETURNING_COLUMNS}
      `,
      [
        input.requestId,
        input.orgId,
        input.virtualKeyId,
        input.gatewayInstanceId,
        input.gatewayEpoch.toString(),
        input.requestedModel,
        input.cacheStatus ?? 'miss',
        input.piiRedactedCount ?? 0,
        input.deadlineAt.toISOString(),
      ],
    );

    const row = result.rows[0];
    if (!row) {
      throw new Error(`Failed to admit logical request ${input.requestId}`);
    }
    return mapRow(row);
  });
}

/**
 * Idempotently transitions an `in_progress` logical request to a terminal status.
 * Repeated finalization with the same terminal status is a no-op; attempting to
 * overwrite a different terminal status throws `LogicalRequestTerminalConflictError`.
 */
export async function finalizeLogicalRequest(
  pool: pg.Pool,
  input: FinalizeLogicalRequestInput,
): Promise<FinalizeLogicalRequestResult> {
  return withTenant(pool, input.orgId, async (client) => {
    const updated = await client.query<GatewayRequestRow>(
      `
      UPDATE gateway_requests
      SET
        status = $3::text,
        final_provider = COALESCE($4::text, final_provider),
        final_model = COALESCE($5::text, final_model),
        attempt_count = COALESCE($6::int, attempt_count),
        http_status = COALESCE($7::int, http_status),
        ttft_ms = COALESCE($8::int, ttft_ms),
        total_latency_ms = COALESCE($9::int, total_latency_ms),
        error_code = COALESCE($10::text, error_code),
        cache_status = COALESCE($11::text, cache_status),
        finalized_at = COALESCE(finalized_at, clock_timestamp())
      WHERE request_id = $1::uuid
        AND org_id = $2::uuid
        AND status = 'in_progress'
      RETURNING ${RETURNING_COLUMNS}
      `,
      [
        input.requestId,
        input.orgId,
        input.status,
        input.finalProvider ?? null,
        input.finalModel ?? null,
        input.attemptCount ?? null,
        input.httpStatus ?? null,
        input.ttftMs ?? null,
        input.totalLatencyMs ?? null,
        input.errorCode ?? null,
        input.cacheStatus ?? null,
      ],
    );

    if (updated.rows[0]) {
      return {
        transitioned: true,
        idempotent: false,
        request: mapRow(updated.rows[0]),
      };
    }

    const existing = await client.query<GatewayRequestRow>(
      `
      SELECT ${RETURNING_COLUMNS}
      FROM gateway_requests
      WHERE request_id = $1::uuid
        AND org_id = $2::uuid
      `,
      [input.requestId, input.orgId],
    );

    const row = existing.rows[0];
    if (!row) {
      throw new LogicalRequestNotFoundError(input.requestId);
    }

    if (row.status === input.status) {
      return {
        transitioned: false,
        idempotent: true,
        request: mapRow(row),
      };
    }

    throw new LogicalRequestTerminalConflictError(input.requestId, row.status, input.status);
  });
}
