export type UserRole = 'admin' | 'member';

export interface AuthPrincipal {
  userId: string;
  orgId: string;
  orgName?: string;
  email?: string;
  role: UserRole;
  csrfToken?: string;
}

export interface UsageBudgetSummary {
  orgId: string;
  billingPeriod: string;
  monthlyBudgetMicrodollars: string;
  canonicalSpendMicrodollars: string;
  remainingBudgetMicrodollars: string;
  confirmedBaseCostMicrodollars: string;
  estimatedBaseCostMicrodollars: string;
  costAdjustmentsMicrodollars: string;
  logicalRequestCount: number;
  providerAttemptCount: number;
}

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
  bucket: 'hour' | 'day';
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

export type ApiErrorCode =
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'RATE_LIMITED'
  | 'INVALID_CREDENTIALS'
  | 'CSRF_ERROR'
  | 'NETWORK_ERROR'
  | 'SERVER_ERROR'
  | 'UNKNOWN';

export class ApiClientError extends Error {
  public readonly status: number;
  public readonly code: ApiErrorCode;

  constructor(message: string, status: number, code: ApiErrorCode) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
  }
}

export type CacheStatus = 'miss' | 'exact_hit' | 'semantic_hit' | 'bypass';

export interface VirtualKeyPolicy {
  allowedModels: string[];
  rpmLimit: number;
  tpmLimit: number;
  concurrentStreamLimit: number;
  exactCacheEnabled: boolean;
  semanticCacheEnabled: boolean;
  piiRedactionEnabled: boolean;
  storePayloads: boolean;
}

export interface VirtualKeyItem extends VirtualKeyPolicy {
  id: string;
  name: string;
  keyPrefix: string;
  createdAt: string;
  revokedAt: string | null;
}

export type CreateVirtualKeyResponse = VirtualKeyItem & { rawKey: string };

export interface KeyPage<T> {
  items: T[];
  nextCursor: string | null;
}

export interface ProviderCredentialItem {
  id: string;
  provider: string;
  label: string;
  keyHint: string;
  isActive: boolean;
  createdAt: string;
}

export interface ProviderCredentialInput {
  label: string;
  credential: string;
}

export interface OrgSettings {
  id: string;
  name: string;
  monthlyBudgetMicrodollars: string;
  createdAt: string;
}

export interface OrgUserItem {
  id: string;
  email: string;
  role: UserRole;
  createdAt: string;
}

export interface TraceListQuery {
  from?: string;
  to?: string;
  status?: string;
  provider?: string;
  model?: string;
  virtualKeyId?: string;
  cursor?: string;
  limit?: number;
}

export interface TraceMetadataItem {
  requestId: string;
  virtualKeyId: string;
  requestedModel: string;
  billingPeriod: string;
  status: string;
  finalProvider: string | null;
  finalModel: string | null;
  attemptCount: number;
  cacheStatus: string;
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
  status: string;
  finalProvider: string | null;
  finalModel: string | null;
  attemptCount: number;
  cacheStatus: string;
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
