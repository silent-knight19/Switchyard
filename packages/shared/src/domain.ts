export const LOGICAL_REQUEST_STATES = [
  'in_progress',
  'completed',
  'failed',
  'client_aborted',
  'interrupted',
] as const;

export type LogicalRequestState = (typeof LOGICAL_REQUEST_STATES)[number];

export const REDIS_ATTEMPT_STATES = [
  'NONE',
  'RESERVED_ACTIVE',
  'LEASE_EXPIRED_HOLD',
  'PENDING_SETTLE',
  'ACKED',
  'CANCELLED',
] as const;

export type RedisAttemptState = (typeof REDIS_ATTEMPT_STATES)[number];

export const PROVIDER_ATTEMPT_STATUSES = ['reserved', 'settled', 'interrupted'] as const;

export type ProviderAttemptStatus = (typeof PROVIDER_ATTEMPT_STATUSES)[number];

export const ATTEMPT_OUTCOMES = [
  'completed',
  'client_aborted',
  'pre_token_timeout',
  'pre_token_error',
  'mid_stream_error',
  'interrupted',
] as const;

export type AttemptOutcome = (typeof ATTEMPT_OUTCOMES)[number];

export const COST_STATUSES = ['estimated', 'confirmed'] as const;

export type CostStatus = (typeof COST_STATUSES)[number];

export const COST_ADJUSTMENT_SOURCES = [
  'provider_usage',
  'provider_invoice',
  'manual_review',
] as const;

export type CostAdjustmentSource = (typeof COST_ADJUSTMENT_SOURCES)[number];

export const GATEWAY_ERROR_CODES = [
  'UNAUTHORIZED',
  'FORBIDDEN',
  'RATE_LIMITED',
  'BUDGET_EXCEEDED',
  'MODEL_NOT_FOUND',
  'MODEL_UNPRICED',
  'INVALID_REQUEST',
  'UPSTREAM_ERROR',
  'UPSTREAM_TIMEOUT',
  'FENCED',
  'RECOVERY_REQUIRED',
  'INTERNAL_ERROR',
] as const;

export type GatewayErrorCode = (typeof GATEWAY_ERROR_CODES)[number];

export interface GatewayErrorPayload {
  code: GatewayErrorCode;
  message: string;
  httpStatus: number;
  retryable: boolean;
  details?: Record<string, unknown>;
}

export class GatewayError extends Error {
  readonly code: GatewayErrorCode;
  readonly httpStatus: number;
  readonly retryable: boolean;
  readonly details?: Record<string, unknown>;

  constructor(payload: GatewayErrorPayload) {
    super(payload.message);
    this.name = 'GatewayError';
    this.code = payload.code;
    this.httpStatus = payload.httpStatus;
    this.retryable = payload.retryable;
    if (payload.details !== undefined) {
      this.details = payload.details;
    }
  }

  toJSON(): GatewayErrorPayload {
    return {
      code: this.code,
      message: this.message,
      httpStatus: this.httpStatus,
      retryable: this.retryable,
      ...(this.details !== undefined ? { details: this.details } : {}),
    };
  }
}
