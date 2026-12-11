export type UserRole = 'admin' | 'member';

export interface AuthPrincipal {
  userId: string;
  orgId: string;
  orgName?: string;
  email: string;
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

export type PrivacyPolicyMode = 'none' | 'redact_pii' | 'zero_retention';

export type CacheStatus = 'miss' | 'exact_hit' | 'semantic_hit' | 'bypass';

export interface VirtualKeyPolicy {
  modelAllowlist: string[];
  rpmLimit: number | null;
  tpmLimit: number | null;
  maxConcurrentStreams: number | null;
  privacyPolicy: PrivacyPolicyMode;
  exactCacheEnabled?: boolean;
  semanticCacheEnabled?: boolean;
  storePayloads?: boolean;
  cacheEnabled?: false;
}

export interface VirtualKeyItem {
  id: string;
  label: string;
  keyHint: string;
  status: 'active' | 'revoked';
  createdAt: string;
  revokedAt?: string | null;
  policy: VirtualKeyPolicy;
}

export interface CreateVirtualKeyRequest {
  label: string;
  modelAllowlist?: string[];
  rpmLimit?: number | null;
  tpmLimit?: number | null;
  maxConcurrentStreams?: number | null;
  privacyPolicy?: PrivacyPolicyMode;
  exactCacheEnabled?: boolean;
  semanticCacheEnabled?: boolean;
}

export interface CreateVirtualKeyResponse {
  key: VirtualKeyItem;
  plaintextKey: string;
}

export type ProviderId = 'openai' | 'anthropic' | 'google' | 'azure_openai';

export type CredentialStatus = 'configured' | 'disabled' | 'verified';

export interface ProviderCredentialItem {
  id: string;
  provider: ProviderId;
  label: string;
  maskedHint: string;
  status: CredentialStatus;
  createdAt: string;
  updatedAt?: string;
}

export interface CreateProviderCredentialRequest {
  provider: ProviderId;
  label: string;
  apiKey: string;
}

export interface UpdateProviderCredentialRequest {
  label?: string;
  apiKey?: string;
  status?: 'configured' | 'disabled';
}

export interface OrgSettings {
  orgId: string;
  orgName: string;
  monthlyBudgetMicrodollars: string;
  billingPeriod: string;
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
