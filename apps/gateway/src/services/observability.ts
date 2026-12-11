import type pg from 'pg';
import { serializeMicrodollars } from '@switchyard/shared';
import { withTenant } from '../db/tenant.js';
import { isValidUuid } from '../auth/virtual-key-management.js';

export type ObservabilityErrorReason = 'INVALID_INPUT' | 'NOT_FOUND' | 'DATABASE_ERROR';

export class ObservabilityError extends Error {
  readonly reason: ObservabilityErrorReason;

  constructor(reason: ObservabilityErrorReason, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'ObservabilityError';
    this.reason = reason;
  }
}

export type RequestStatus =
  'in_progress' | 'completed' | 'failed' | 'client_aborted' | 'interrupted';

export type CacheStatus = 'miss' | 'exact_hit' | 'semantic_hit' | 'bypass';
export type TimeBucket = 'hour' | 'day';

const BILLING_PERIOD_REGEX = /^[0-9]{4}-(0[1-9]|1[0-2])$/;
const VALID_REQUEST_STATUSES = new Set<string>([
  'in_progress',
  'completed',
  'failed',
  'client_aborted',
  'interrupted',
]);
const VALID_CACHE_STATUSES = new Set<string>(['miss', 'exact_hit', 'semantic_hit', 'bypass']);
const MAX_RANGE_MS = 90 * 24 * 60 * 60 * 1000; // 90 days
const DEFAULT_AGGREGATE_WINDOW_MS = 24 * 60 * 60 * 1000; // 24 hours
const DEFAULT_PAGE_LIMIT = 50;
const MAX_PAGE_LIMIT = 100;

export function getCurrentUtcBillingPeriod(now: Date = new Date()): string {
  const year = now.getUTCFullYear();
  const month = String(now.getUTCMonth() + 1).padStart(2, '0');
  return `${year}-${month}`;
}

export function validateBillingPeriod(billingPeriod: unknown): string {
  if (billingPeriod === undefined || billingPeriod === null || billingPeriod === '') {
    return getCurrentUtcBillingPeriod();
  }
  if (typeof billingPeriod !== 'string' || !BILLING_PERIOD_REGEX.test(billingPeriod)) {
    throw new ObservabilityError(
      'INVALID_INPUT',
      'Invalid billingPeriod; expected YYYY-MM format.',
    );
  }
  return billingPeriod;
}

export function parseIsoDate(value: unknown, fieldName: string): Date {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new ObservabilityError('INVALID_INPUT', `Invalid ${fieldName}; expected ISO-8601 date.`);
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    throw new ObservabilityError('INVALID_INPUT', `Invalid ${fieldName}; expected ISO-8601 date.`);
  }
  return parsed;
}

export function resolveDateRange(
  fromInput: unknown,
  toInput: unknown,
  now: Date = new Date(),
): { from: Date; to: Date } {
  const to = toInput !== undefined && toInput !== '' ? parseIsoDate(toInput, 'to') : now;
  const from =
    fromInput !== undefined && fromInput !== ''
      ? parseIsoDate(fromInput, 'from')
      : new Date(to.getTime() - DEFAULT_AGGREGATE_WINDOW_MS);

  if (from.getTime() > to.getTime()) {
    throw new ObservabilityError('INVALID_INPUT', '`from` must be less than or equal to `to`.');
  }
  if (to.getTime() - from.getTime() > MAX_RANGE_MS) {
    throw new ObservabilityError(
      'INVALID_INPUT',
      'Date range exceeds maximum allowed window of 90 days.',
    );
  }
  return { from, to };
}

export interface TraceCursor {
  createdAt: string;
  requestId: string;
}

export function encodeTraceCursor(cursor: TraceCursor): string {
  return Buffer.from(JSON.stringify(cursor), 'utf8').toString('base64url');
}

export function decodeTraceCursor(raw: unknown): TraceCursor {
  if (typeof raw !== 'string' || raw.trim() === '') {
    throw new ObservabilityError('INVALID_INPUT', 'Invalid cursor.');
  }
  try {
    const decoded = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8')) as unknown;
    if (
      typeof decoded !== 'object' ||
      decoded === null ||
      typeof (decoded as Record<string, unknown>).createdAt !== 'string' ||
      typeof (decoded as Record<string, unknown>).requestId !== 'string'
    ) {
      throw new Error('Malformed cursor payload');
    }
    const { createdAt, requestId } = decoded as TraceCursor;
    const parsedDate = new Date(createdAt);
    if (Number.isNaN(parsedDate.getTime()) || !isValidUuid(requestId)) {
      throw new Error('Invalid cursor fields');
    }
    // Preserve PostgreSQL's microseconds in the opaque cursor; Date truncates them.
    if (
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}(?:\d{3})?Z$/.test(createdAt) ||
      parsedDate.toISOString().slice(0, 23) !== createdAt.slice(0, 23)
    ) {
      throw new Error('Noncanonical cursor timestamp');
    }
    return { createdAt, requestId };
  } catch {
    throw new ObservabilityError('INVALID_INPUT', 'Invalid pagination cursor.');
  }
}

export function parsePageLimit(raw: unknown): number {
  if (raw === undefined || raw === null || raw === '') {
    return DEFAULT_PAGE_LIMIT;
  }
  const num = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isInteger(num) || num < 1 || num > MAX_PAGE_LIMIT) {
    throw new ObservabilityError(
      'INVALID_INPUT',
      `Invalid limit; must be an integer between 1 and ${MAX_PAGE_LIMIT}.`,
    );
  }
  return num;
}

function toBigInt(value: string | number | bigint | null | undefined): bigint {
  if (value === null || value === undefined) {
    return 0n;
  }
  return BigInt(value);
}

function toNullableNumber(value: string | number | null | undefined): number | null {
  if (value === null || value === undefined) {
    return null;
  }
  const num = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(num) ? num : null;
}

function toIsoString(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function toNullableIsoString(value: Date | string | null | undefined): string | null {
  if (value === null || value === undefined) {
    return null;
  }
  return toIsoString(value);
}

// SW-4.1.1: Canonical usage & budget read model
export interface UsageBudgetSummary {
  orgId: string;
  billingPeriod: string;
  monthlyBudgetMicrodollars: string;
  canonicalSpendMicrodollars: string;
  remainingBudgetMicrodollars: string;
  confirmedBaseCostMicrodollars: string;
  estimatedBaseCostMicrodollars: string;
  reservedEstimateMicrodollars: string;
  costAdjustmentsMicrodollars: string;
  logicalRequestCount: number;
  providerAttemptCount: number;
}

// SW-4.1.2: Observability aggregates
export interface ProviderDistributionItem {
  provider: string;
  requestCount: number;
  completedCount: number;
  failedCount: number;
}

export interface ModelDistributionItem {
  model: string;
  requestCount: number;
  completedCount: number;
  failedCount: number;
}

export interface TimeBucketSummary {
  bucketStart: string;
  totalRequests: number;
  completedRequests: number;
  failedRequests: number;
  inProgressRequests: number;
  p50TtftMs: number | null;
  p95TtftMs: number | null;
  p50TotalLatencyMs: number | null;
  p95TotalLatencyMs: number | null;
}

export interface ObservabilityAggregates {
  from: string;
  to: string;
  bucket: TimeBucket;
  totalRequests: number;
  completedRequests: number;
  failedRequests: number;
  inProgressRequests: number;
  successRate: number | null;
  p50TtftMs: number | null;
  p95TtftMs: number | null;
  p50TotalLatencyMs: number | null;
  p95TotalLatencyMs: number | null;
  providerDistribution: ProviderDistributionItem[];
  modelDistribution: ModelDistributionItem[];
  timeBuckets: TimeBucketSummary[];
}

export interface ObservabilityAggregatesQuery {
  from?: string;
  to?: string;
  bucket?: TimeBucket;
}

// SW-4.1.3: Trace metadata filtering & keyset pagination
export interface TraceListQuery {
  from?: string;
  to?: string;
  status?: string;
  provider?: string;
  model?: string;
  virtualKeyId?: string;
  cacheStatus?: string;
  cursor?: string;
  limit?: number | string;
}

export interface TraceMetadataItem {
  requestId: string;
  virtualKeyId: string;
  requestedModel: string;
  billingPeriod: string;
  status: RequestStatus;
  finalProvider: string | null;
  finalModel: string | null;
  attemptCount: number;
  cacheStatus: CacheStatus;
  httpStatus: number | null;
  ttftMs: number | null;
  totalLatencyMs: number | null;
  piiRedactedCount: number;
  errorCode: string | null;
  admittedAt: string;
  createdAt: string;
  finalizedAt: string | null;
}

export interface TraceListResult {
  items: TraceMetadataItem[];
  nextCursor: string | null;
  hasMore: boolean;
}

// SW-4.1.4: Request and attempt detail
export interface CostAdjustmentDetail {
  adjustmentId: string;
  attemptId: string;
  previousCostMicrodollars: string;
  correctedCostMicrodollars: string;
  deltaMicrodollars: string;
  source: string;
  sourceReference: string | null;
  createdAt: string;
}

export interface ProviderAttemptDetail {
  attemptId: string;
  attemptNumber: number;
  isPrimary: boolean;
  isFallback: boolean;
  provider: string;
  model: string;
  sanitizedFields: string[];
  status: string;
  outcome: string | null;
  tokensIn: number | null;
  tokensOut: number | null;
  durationMs: number | null;
  httpStatus: number | null;
  estimatedCostMicrodollars: string;
  actualCostMicrodollars: string | null;
  effectiveCostMicrodollars: string;
  costStatus: string;
  admittedAt: string;
  settledAt: string | null;
  createdAt: string;
  adjustments: CostAdjustmentDetail[];
}

export interface RequestDetail {
  requestId: string;
  orgId: string;
  virtualKeyId: string;
  requestedModel: string;
  billingPeriod: string;
  status: RequestStatus;
  finalProvider: string | null;
  finalModel: string | null;
  attemptCount: number;
  cacheStatus: CacheStatus;
  httpStatus: number | null;
  ttftMs: number | null;
  totalLatencyMs: number | null;
  piiRedactedCount: number;
  errorCode: string | null;
  admittedAt: string;
  createdAt: string;
  finalizedAt: string | null;
  confirmedBaseCostMicrodollars: string;
  estimatedBaseCostMicrodollars: string;
  totalAdjustmentMicrodollars: string;
  canonicalFinalCostMicrodollars: string;
  attempts: ProviderAttemptDetail[];
}

export type TracePayloadStatus =
  'available' | 'truncated' | 'omitted_by_policy' | 'unavailable' | 'expired';

export interface RequestPayloadResult {
  requestId: string;
  orgId: string;
  status: TracePayloadStatus;
  piiRedactionApplied: boolean;
  piiRedactedCount: number;
  truncated: boolean;
  expiresAt: string | null;
  requestBody: unknown | null;
  responseText: string | null;
}

export class ObservabilityService {
  private readonly pool: pg.Pool;

  constructor(options: { pool: pg.Pool }) {
    this.pool = options.pool;
  }

  async getUsageBudgetSummary(
    orgId: string,
    billingPeriodInput?: unknown,
  ): Promise<UsageBudgetSummary> {
    const billingPeriod = validateBillingPeriod(billingPeriodInput);

    try {
      return await withTenant(this.pool, orgId, async (client) => {
        // One PostgreSQL statement gives all aggregates the same MVCC snapshot.
        const result = await client.query<{
          monthly_budget_microdollars: string;
          logical_request_count: string;
          provider_attempt_count: string;
          confirmed_base_cost: string;
          estimated_base_cost: string;
          reserved_estimate: string;
          total_adjustments: string;
        }>(
          `SELECT o.monthly_budget_microdollars::text,
             (SELECT COUNT(*)::text FROM gateway_requests
                WHERE org_id = o.id AND billing_period = $2) AS logical_request_count,
             a.provider_attempt_count, a.confirmed_base_cost, a.estimated_base_cost,
             a.reserved_estimate,
             (SELECT COALESCE(SUM(pca.delta_microdollars), 0)::text
                FROM provider_cost_adjustments pca
                JOIN provider_attempts pa ON pa.attempt_id = pca.attempt_id
                  AND pa.org_id = pca.org_id
                WHERE pca.org_id = o.id AND pa.billing_period = $2
                  AND pa.status IN ('settled', 'interrupted')) AS total_adjustments
           FROM organizations o
           CROSS JOIN LATERAL (
             SELECT COUNT(*)::text AS provider_attempt_count,
               COALESCE(SUM(effective_cost_microdollars) FILTER
                 (WHERE status IN ('settled', 'interrupted') AND cost_status = 'confirmed'), 0)::text AS confirmed_base_cost,
               COALESCE(SUM(effective_cost_microdollars) FILTER
                 (WHERE status IN ('settled', 'interrupted') AND cost_status = 'estimated'), 0)::text AS estimated_base_cost,
               COALESCE(SUM(estimated_cost_microdollars) FILTER
                 (WHERE status = 'reserved'), 0)::text AS reserved_estimate
             FROM provider_attempts WHERE org_id = o.id AND billing_period = $2
           ) a
           WHERE o.id = $1`,
          [orgId, billingPeriod],
        );

        const row = result.rows[0];
        if (!row) {
          throw new ObservabilityError('NOT_FOUND', 'Organization not found.');
        }

        const monthlyBudget = toBigInt(row.monthly_budget_microdollars);
        const confirmedBaseCost = toBigInt(row.confirmed_base_cost);
        const estimatedBaseCost = toBigInt(row.estimated_base_cost);
        const costAdjustments = toBigInt(row.total_adjustments);
        const canonicalSpend = confirmedBaseCost + estimatedBaseCost + costAdjustments;
        const remainingBudget = monthlyBudget - canonicalSpend;

        return {
          orgId,
          billingPeriod,
          monthlyBudgetMicrodollars: serializeMicrodollars(monthlyBudget),
          canonicalSpendMicrodollars: serializeMicrodollars(canonicalSpend, {
            allowNegative: true,
          }),
          remainingBudgetMicrodollars: serializeMicrodollars(remainingBudget, {
            allowNegative: true,
          }),
          confirmedBaseCostMicrodollars: serializeMicrodollars(confirmedBaseCost),
          estimatedBaseCostMicrodollars: serializeMicrodollars(estimatedBaseCost),
          reservedEstimateMicrodollars: serializeMicrodollars(toBigInt(row.reserved_estimate)),
          costAdjustmentsMicrodollars: serializeMicrodollars(costAdjustments, {
            allowNegative: true,
          }),
          logicalRequestCount: Number(row.logical_request_count),
          providerAttemptCount: Number(row.provider_attempt_count),
        };
      });
    } catch (err) {
      if (err instanceof ObservabilityError) {
        throw err;
      }
      throw new ObservabilityError('DATABASE_ERROR', 'Failed to query usage and budget summary.', {
        cause: err,
      });
    }
  }

  async getAggregates(
    orgId: string,
    query: ObservabilityAggregatesQuery = {},
  ): Promise<ObservabilityAggregates> {
    const { from, to } = resolveDateRange(query.from, query.to);
    const bucket: TimeBucket = query.bucket ?? 'hour';
    if (bucket !== 'hour' && bucket !== 'day') {
      throw new ObservabilityError('INVALID_INPUT', "Invalid bucket; expected 'hour' or 'day'.");
    }

    try {
      return await withTenant(this.pool, orgId, async (client) => {
        const summaryResult = await client.query<{
          total_requests: string;
          completed_requests: string;
          failed_requests: string;
          in_progress_requests: string;
          p50_ttft_ms: string | null;
          p95_ttft_ms: string | null;
          p50_total_latency_ms: string | null;
          p95_total_latency_ms: string | null;
        }>(
          `SELECT
             COUNT(*)::text AS total_requests,
             COUNT(*) FILTER (WHERE status = 'completed')::text AS completed_requests,
             COUNT(*) FILTER (WHERE status IN ('failed', 'client_aborted', 'interrupted'))::text AS failed_requests,
             COUNT(*) FILTER (WHERE status = 'in_progress')::text AS in_progress_requests,
             PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY ttft_ms) FILTER (WHERE ttft_ms IS NOT NULL) AS p50_ttft_ms,
             PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY ttft_ms) FILTER (WHERE ttft_ms IS NOT NULL) AS p95_ttft_ms,
             PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY total_latency_ms) FILTER (WHERE total_latency_ms IS NOT NULL) AS p50_total_latency_ms,
             PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY total_latency_ms) FILTER (WHERE total_latency_ms IS NOT NULL) AS p95_total_latency_ms
           FROM gateway_requests
           WHERE org_id = $1 AND created_at >= $2 AND created_at <= $3`,
          [orgId, from.toISOString(), to.toISOString()],
        );

        const providerResult = await client.query<{
          provider: string;
          request_count: string;
          completed_count: string;
          failed_count: string;
        }>(
          `SELECT
             COALESCE(final_provider, 'unassigned') AS provider,
             COUNT(*)::text AS request_count,
             COUNT(*) FILTER (WHERE status = 'completed')::text AS completed_count,
             COUNT(*) FILTER (WHERE status IN ('failed', 'client_aborted', 'interrupted'))::text AS failed_count
           FROM gateway_requests
           WHERE org_id = $1 AND created_at >= $2 AND created_at <= $3
           GROUP BY COALESCE(final_provider, 'unassigned')
           ORDER BY COUNT(*) DESC, provider ASC`,
          [orgId, from.toISOString(), to.toISOString()],
        );

        const modelResult = await client.query<{
          model: string;
          request_count: string;
          completed_count: string;
          failed_count: string;
        }>(
          `SELECT
             requested_model AS model,
             COUNT(*)::text AS request_count,
             COUNT(*) FILTER (WHERE status = 'completed')::text AS completed_count,
             COUNT(*) FILTER (WHERE status IN ('failed', 'client_aborted', 'interrupted'))::text AS failed_count
           FROM gateway_requests
           WHERE org_id = $1 AND created_at >= $2 AND created_at <= $3
           GROUP BY requested_model
           ORDER BY COUNT(*) DESC, model ASC`,
          [orgId, from.toISOString(), to.toISOString()],
        );

        const bucketResult = await client.query<{
          bucket_start: Date;
          total_requests: string;
          completed_requests: string;
          failed_requests: string;
          in_progress_requests: string;
          p50_ttft_ms: string | null;
          p95_ttft_ms: string | null;
          p50_total_latency_ms: string | null;
          p95_total_latency_ms: string | null;
        }>(
          `SELECT
             date_trunc($4, created_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS bucket_start,
             COUNT(*)::text AS total_requests,
             COUNT(*) FILTER (WHERE status = 'completed')::text AS completed_requests,
             COUNT(*) FILTER (WHERE status IN ('failed', 'client_aborted', 'interrupted'))::text AS failed_requests,
             COUNT(*) FILTER (WHERE status = 'in_progress')::text AS in_progress_requests,
             PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY ttft_ms) FILTER (WHERE ttft_ms IS NOT NULL) AS p50_ttft_ms,
             PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY ttft_ms) FILTER (WHERE ttft_ms IS NOT NULL) AS p95_ttft_ms,
             PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY total_latency_ms) FILTER (WHERE total_latency_ms IS NOT NULL) AS p50_total_latency_ms,
             PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY total_latency_ms) FILTER (WHERE total_latency_ms IS NOT NULL) AS p95_total_latency_ms
           FROM gateway_requests
           WHERE org_id = $1 AND created_at >= $2 AND created_at <= $3
           GROUP BY 1
           ORDER BY 1 ASC`,
          [orgId, from.toISOString(), to.toISOString(), bucket],
        );

        const row = summaryResult.rows[0];
        const totalRequests = Number(row?.total_requests ?? '0');
        const completedRequests = Number(row?.completed_requests ?? '0');
        const failedRequests = Number(row?.failed_requests ?? '0');
        const inProgressRequests = Number(row?.in_progress_requests ?? '0');

        return {
          from: from.toISOString(),
          to: to.toISOString(),
          bucket,
          totalRequests,
          completedRequests,
          failedRequests,
          inProgressRequests,
          successRate: totalRequests > 0 ? completedRequests / totalRequests : null,
          p50TtftMs: toNullableNumber(row?.p50_ttft_ms),
          p95TtftMs: toNullableNumber(row?.p95_ttft_ms),
          p50TotalLatencyMs: toNullableNumber(row?.p50_total_latency_ms),
          p95TotalLatencyMs: toNullableNumber(row?.p95_total_latency_ms),
          providerDistribution: providerResult.rows.map((r) => ({
            provider: r.provider,
            requestCount: Number(r.request_count),
            completedCount: Number(r.completed_count),
            failedCount: Number(r.failed_count),
          })),
          modelDistribution: modelResult.rows.map((r) => ({
            model: r.model,
            requestCount: Number(r.request_count),
            completedCount: Number(r.completed_count),
            failedCount: Number(r.failed_count),
          })),
          timeBuckets: bucketResult.rows.map((r) => ({
            bucketStart: toIsoString(r.bucket_start),
            totalRequests: Number(r.total_requests),
            completedRequests: Number(r.completed_requests),
            failedRequests: Number(r.failed_requests),
            inProgressRequests: Number(r.in_progress_requests),
            p50TtftMs: toNullableNumber(r.p50_ttft_ms),
            p95TtftMs: toNullableNumber(r.p95_ttft_ms),
            p50TotalLatencyMs: toNullableNumber(r.p50_total_latency_ms),
            p95TotalLatencyMs: toNullableNumber(r.p95_total_latency_ms),
          })),
        };
      });
    } catch (err) {
      if (err instanceof ObservabilityError) {
        throw err;
      }
      throw new ObservabilityError('DATABASE_ERROR', 'Failed to query observability aggregates.', {
        cause: err,
      });
    }
  }

  async listTraces(orgId: string, query: TraceListQuery = {}): Promise<TraceListResult> {
    const limit = parsePageLimit(query.limit);
    const cursor = query.cursor !== undefined ? decodeTraceCursor(query.cursor) : null;

    if (query.status !== undefined && !VALID_REQUEST_STATUSES.has(query.status)) {
      throw new ObservabilityError('INVALID_INPUT', 'Invalid status filter.');
    }
    if (query.cacheStatus !== undefined && !VALID_CACHE_STATUSES.has(query.cacheStatus)) {
      throw new ObservabilityError('INVALID_INPUT', 'Invalid cacheStatus filter.');
    }
    if (query.virtualKeyId !== undefined && !isValidUuid(query.virtualKeyId)) {
      throw new ObservabilityError('INVALID_INPUT', 'Invalid virtualKeyId filter.');
    }

    const fromDate = query.from !== undefined ? parseIsoDate(query.from, 'from') : null;
    const toDate = query.to !== undefined ? parseIsoDate(query.to, 'to') : null;
    if (fromDate && toDate && fromDate.getTime() > toDate.getTime()) {
      throw new ObservabilityError('INVALID_INPUT', '`from` must be less than or equal to `to`.');
    }

    const conditions: string[] = ['org_id = $1'];
    const params: unknown[] = [orgId];

    const pushParam = (val: unknown): string => {
      params.push(val);
      return `$${params.length}`;
    };

    if (fromDate) {
      conditions.push(`created_at >= ${pushParam(fromDate.toISOString())}`);
    }
    if (toDate) {
      conditions.push(`created_at <= ${pushParam(toDate.toISOString())}`);
    }
    if (query.status !== undefined) {
      conditions.push(`status = ${pushParam(query.status)}`);
    }
    if (query.provider !== undefined) {
      conditions.push(`final_provider = ${pushParam(query.provider)}`);
    }
    if (query.model !== undefined) {
      conditions.push(`requested_model = ${pushParam(query.model)}`);
    }
    if (query.virtualKeyId !== undefined) {
      conditions.push(`virtual_key_id = ${pushParam(query.virtualKeyId)}`);
    }
    if (query.cacheStatus !== undefined) {
      conditions.push(`cache_status = ${pushParam(query.cacheStatus)}`);
    }
    if (cursor) {
      const cAt = pushParam(cursor.createdAt);
      const cId = pushParam(cursor.requestId);
      conditions.push(`(created_at, request_id) < (${cAt}::timestamptz, ${cId}::uuid)`);
    }

    const limitParam = pushParam(limit + 1);

    try {
      return await withTenant(this.pool, orgId, async (client) => {
        const result = await client.query<{
          request_id: string;
          virtual_key_id: string;
          requested_model: string;
          billing_period: string;
          status: RequestStatus;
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
          created_at: Date;
          cursor_created_at: string;
          finalized_at: Date | null;
        }>(
          `SELECT
             request_id,
             virtual_key_id,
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
             created_at,
             to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS cursor_created_at,
             finalized_at
           FROM gateway_requests
           WHERE ${conditions.join(' AND ')}
           ORDER BY created_at DESC, request_id DESC
           LIMIT ${limitParam}`,
          params,
        );

        const hasMore = result.rows.length > limit;
        const rows = hasMore ? result.rows.slice(0, limit) : result.rows;
        const items: TraceMetadataItem[] = rows.map((r) => ({
          requestId: r.request_id,
          virtualKeyId: r.virtual_key_id,
          requestedModel: r.requested_model,
          billingPeriod: r.billing_period,
          status: r.status,
          finalProvider: r.final_provider,
          finalModel: r.final_model,
          attemptCount: r.attempt_count,
          cacheStatus: r.cache_status,
          httpStatus: r.http_status,
          ttftMs: r.ttft_ms,
          totalLatencyMs: r.total_latency_ms,
          piiRedactedCount: r.pii_redacted_count,
          errorCode: r.error_code,
          admittedAt: toIsoString(r.admitted_at),
          createdAt: toIsoString(r.created_at),
          finalizedAt: toNullableIsoString(r.finalized_at),
        }));

        const lastRow = rows.at(-1);
        const nextCursor =
          hasMore && lastRow
            ? encodeTraceCursor({
                createdAt: lastRow.cursor_created_at,
                requestId: lastRow.request_id,
              })
            : null;

        return { items, nextCursor, hasMore };
      });
    } catch (err) {
      if (err instanceof ObservabilityError) {
        throw err;
      }
      throw new ObservabilityError('DATABASE_ERROR', 'Failed to list trace metadata.', {
        cause: err,
      });
    }
  }

  async getRequestDetail(orgId: string, requestId: string): Promise<RequestDetail> {
    if (!isValidUuid(requestId)) {
      throw new ObservabilityError('INVALID_INPUT', 'Invalid requestId.');
    }

    try {
      return await withTenant(this.pool, orgId, async (client) => {
        const reqResult = await client.query<{
          request_id: string;
          org_id: string;
          virtual_key_id: string;
          requested_model: string;
          billing_period: string;
          status: RequestStatus;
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
          created_at: Date;
          finalized_at: Date | null;
        }>(
          `SELECT
             request_id,
             org_id,
             virtual_key_id,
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
             created_at,
             finalized_at
           FROM gateway_requests
           WHERE org_id = $1 AND request_id = $2`,
          [orgId, requestId],
        );

        if (reqResult.rows.length === 0) {
          throw new ObservabilityError('NOT_FOUND', 'Request not found.');
        }

        const reqRow = reqResult.rows[0]!;

        const attemptsResult = await client.query<{
          attempt_id: string;
          attempt_number: number;
          provider: string;
          model: string;
          sanitized_fields: string[];
          status: string;
          outcome: string | null;
          tokens_in: number | null;
          tokens_out: number | null;
          duration_ms: number | null;
          http_status: number | null;
          estimated_cost_microdollars: string;
          actual_cost_microdollars: string | null;
          effective_cost_microdollars: string;
          cost_status: string;
          admitted_at: Date;
          settled_at: Date | null;
          created_at: Date;
        }>(
          `SELECT
             attempt_id,
             attempt_number,
             provider,
             model,
             sanitized_fields,
             status,
             outcome,
             tokens_in,
             tokens_out,
             duration_ms,
             http_status,
             estimated_cost_microdollars::text AS estimated_cost_microdollars,
             actual_cost_microdollars::text AS actual_cost_microdollars,
             effective_cost_microdollars::text AS effective_cost_microdollars,
             cost_status,
             admitted_at,
             settled_at,
             created_at
           FROM provider_attempts
           WHERE org_id = $1 AND request_id = $2
           ORDER BY attempt_number ASC, attempt_id ASC`,
          [orgId, requestId],
        );

        const adjustmentsResult = await client.query<{
          adjustment_id: string;
          attempt_id: string;
          previous_cost_microdollars: string;
          corrected_cost_microdollars: string;
          delta_microdollars: string;
          source: string;
          source_reference: string | null;
          created_at: Date;
        }>(
          `SELECT
             pca.adjustment_id,
             pca.attempt_id,
             pca.previous_cost_microdollars::text AS previous_cost_microdollars,
             pca.corrected_cost_microdollars::text AS corrected_cost_microdollars,
             pca.delta_microdollars::text AS delta_microdollars,
             pca.source,
             pca.source_reference,
             pca.created_at
           FROM provider_cost_adjustments pca
           INNER JOIN provider_attempts pa
             ON pa.attempt_id = pca.attempt_id AND pa.org_id = pca.org_id
           WHERE pca.org_id = $1 AND pa.request_id = $2
           ORDER BY pca.created_at ASC, pca.adjustment_id ASC`,
          [orgId, requestId],
        );

        const adjustmentsByAttempt = new Map<string, CostAdjustmentDetail[]>();
        let totalAdjustment = 0n;

        for (const adj of adjustmentsResult.rows) {
          const delta = toBigInt(adj.delta_microdollars);
          totalAdjustment += delta;
          const list = adjustmentsByAttempt.get(adj.attempt_id) ?? [];
          list.push({
            adjustmentId: adj.adjustment_id,
            attemptId: adj.attempt_id,
            previousCostMicrodollars: serializeMicrodollars(
              toBigInt(adj.previous_cost_microdollars),
            ),
            correctedCostMicrodollars: serializeMicrodollars(
              toBigInt(adj.corrected_cost_microdollars),
            ),
            deltaMicrodollars: serializeMicrodollars(delta, { allowNegative: true }),
            source: adj.source,
            sourceReference: adj.source_reference,
            createdAt: toIsoString(adj.created_at),
          });
          adjustmentsByAttempt.set(adj.attempt_id, list);
        }

        let confirmedBaseCost = 0n;
        let estimatedBaseCost = 0n;

        const attempts: ProviderAttemptDetail[] = attemptsResult.rows.map((att) => {
          const effective = toBigInt(att.effective_cost_microdollars);
          if (att.status !== 'reserved') {
            if (att.cost_status === 'confirmed') {
              confirmedBaseCost += effective;
            } else {
              estimatedBaseCost += effective;
            }
          }

          return {
            attemptId: att.attempt_id,
            attemptNumber: att.attempt_number,
            isPrimary: att.attempt_number === 1,
            isFallback: att.attempt_number > 1,
            provider: att.provider,
            model: att.model,
            sanitizedFields: att.sanitized_fields,
            status: att.status,
            outcome: att.outcome,
            tokensIn: att.tokens_in,
            tokensOut: att.tokens_out,
            durationMs: att.duration_ms,
            httpStatus: att.http_status,
            estimatedCostMicrodollars: serializeMicrodollars(
              toBigInt(att.estimated_cost_microdollars),
            ),
            actualCostMicrodollars:
              att.actual_cost_microdollars !== null
                ? serializeMicrodollars(toBigInt(att.actual_cost_microdollars))
                : null,
            effectiveCostMicrodollars: serializeMicrodollars(effective),
            costStatus: att.cost_status,
            admittedAt: toIsoString(att.admitted_at),
            settledAt: toNullableIsoString(att.settled_at),
            createdAt: toIsoString(att.created_at),
            adjustments: adjustmentsByAttempt.get(att.attempt_id) ?? [],
          };
        });

        const canonicalFinalCost = confirmedBaseCost + estimatedBaseCost + totalAdjustment;

        return {
          requestId: reqRow.request_id,
          orgId: reqRow.org_id,
          virtualKeyId: reqRow.virtual_key_id,
          requestedModel: reqRow.requested_model,
          billingPeriod: reqRow.billing_period,
          status: reqRow.status,
          finalProvider: reqRow.final_provider,
          finalModel: reqRow.final_model,
          attemptCount: reqRow.attempt_count,
          cacheStatus: reqRow.cache_status,
          httpStatus: reqRow.http_status,
          ttftMs: reqRow.ttft_ms,
          totalLatencyMs: reqRow.total_latency_ms,
          piiRedactedCount: reqRow.pii_redacted_count,
          errorCode: reqRow.error_code,
          admittedAt: toIsoString(reqRow.admitted_at),
          createdAt: toIsoString(reqRow.created_at),
          finalizedAt: toNullableIsoString(reqRow.finalized_at),
          confirmedBaseCostMicrodollars: serializeMicrodollars(confirmedBaseCost),
          estimatedBaseCostMicrodollars: serializeMicrodollars(estimatedBaseCost),
          totalAdjustmentMicrodollars: serializeMicrodollars(totalAdjustment, {
            allowNegative: true,
          }),
          canonicalFinalCostMicrodollars: serializeMicrodollars(canonicalFinalCost, {
            allowNegative: true,
          }),
          attempts,
        };
      });
    } catch (err) {
      if (err instanceof ObservabilityError) {
        throw err;
      }
      throw new ObservabilityError('DATABASE_ERROR', 'Failed to query request detail.', {
        cause: err,
      });
    }
  }

  async getRequestPayload(
    orgId: string,
    requestId: string,
    now: Date = new Date(),
  ): Promise<RequestPayloadResult> {
    if (!isValidUuid(requestId)) {
      throw new ObservabilityError('INVALID_INPUT', 'Invalid requestId.');
    }

    try {
      return await withTenant(this.pool, orgId, async (client) => {
        const reqResult = await client.query<{
          request_id: string;
          org_id: string;
          pii_redacted_count: number;
          created_at: Date;
          store_payloads: boolean;
        }>(
          `SELECT
             gr.request_id,
             gr.org_id,
             gr.pii_redacted_count,
             gr.created_at,
             vk.store_payloads
           FROM gateway_requests gr
           INNER JOIN virtual_keys vk
             ON vk.id = gr.virtual_key_id AND vk.org_id = gr.org_id
           WHERE gr.org_id = $1 AND gr.request_id = $2`,
          [orgId, requestId],
        );

        if (reqResult.rows.length === 0) {
          throw new ObservabilityError('NOT_FOUND', 'Request not found.');
        }

        const reqRow = reqResult.rows[0]!;
        const piiRedactedCount = reqRow.pii_redacted_count;
        const piiRedactionApplied = piiRedactedCount > 0;

        if (!reqRow.store_payloads) {
          return {
            requestId: reqRow.request_id,
            orgId: reqRow.org_id,
            status: 'omitted_by_policy',
            piiRedactionApplied,
            piiRedactedCount,
            truncated: false,
            expiresAt: null,
            requestBody: null,
            responseText: null,
          };
        }

        const payloadResult = await client.query<{
          request_body: unknown | null;
          response_text: string | null;
          truncated: boolean;
          expires_at: Date;
        }>(
          `SELECT request_body, response_text, truncated, expires_at
           FROM trace_payloads
           WHERE org_id = $1 AND request_id = $2`,
          [orgId, requestId],
        );

        if (payloadResult.rows.length === 0) {
          const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;
          const isExpiredByAge =
            now.getTime() - new Date(reqRow.created_at).getTime() >= sevenDaysMs;
          return {
            requestId: reqRow.request_id,
            orgId: reqRow.org_id,
            status: isExpiredByAge ? 'expired' : 'unavailable',
            piiRedactionApplied,
            piiRedactedCount,
            truncated: false,
            expiresAt: null,
            requestBody: null,
            responseText: null,
          };
        }

        const payloadRow = payloadResult.rows[0]!;
        const expiresAt = new Date(payloadRow.expires_at);
        if (expiresAt.getTime() <= now.getTime()) {
          return {
            requestId: reqRow.request_id,
            orgId: reqRow.org_id,
            status: 'expired',
            piiRedactionApplied,
            piiRedactedCount,
            truncated: false,
            expiresAt: expiresAt.toISOString(),
            requestBody: null,
            responseText: null,
          };
        }

        return {
          requestId: reqRow.request_id,
          orgId: reqRow.org_id,
          status: payloadRow.truncated ? 'truncated' : 'available',
          piiRedactionApplied,
          piiRedactedCount,
          truncated: payloadRow.truncated,
          expiresAt: expiresAt.toISOString(),
          requestBody: payloadRow.request_body,
          responseText: payloadRow.response_text,
        };
      });
    } catch (err) {
      if (err instanceof ObservabilityError) {
        throw err;
      }
      throw new ObservabilityError('DATABASE_ERROR', 'Failed to query request payload.', {
        cause: err,
      });
    }
  }
}
