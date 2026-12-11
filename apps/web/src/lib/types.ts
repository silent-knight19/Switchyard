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
