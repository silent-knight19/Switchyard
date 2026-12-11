import type { ValidatedDispatchRequest } from '../policies/request-validation.js';
import type { NormalizedProviderReply, ProviderStreamEvent } from '@switchyard/shared';
import type { CachedCanonicalCompletion } from '../cache/exact-cache-service.js';

/** Shared reply contract for adapters that can produce both streaming and JSON responses. */
export interface ProviderReplyAdapter {
  stream(request: ProviderDispatchRequest): AsyncIterable<ProviderStreamEvent>;
  reply(request: ProviderDispatchRequest): Promise<NormalizedProviderReply>;
}

/**
 * Normalized outcome of a single upstream provider attempt (Architecture v1.2 §11.8).
 */
export type AttemptOutcome =
  | 'completed'
  | 'client_aborted'
  | 'pre_token_timeout'
  | 'pre_token_error'
  | 'mid_stream_error'
  | 'interrupted';

/**
 * Normalized result returned by a provider adapter or synthetic dispatcher.
 */
export interface NormalizedAttemptResult {
  outcome: AttemptOutcome;
  httpStatus: number | null;
  tokensIn: number | null;
  tokensOut: number | null;
  durationMs: number;
  /** Authoritative provider-reported cost in integer microdollars, if available. */
  actualCostMicrodollars: bigint | null;
  errorCode: string | null;
  finishReason?: string | null;
  retryableUpstream?: boolean;
  retryAfterMs?: number;
}

/**
 * Input passed to a provider adapter or synthetic dispatcher for a single admitted attempt.
 */
export interface ProviderDispatchRequest {
  requestId: string;
  attemptId: string;
  orgId: string;
  provider: string;
  model: string;
  hardDeadlineAt: Date;
  readonly payload?: ValidatedDispatchRequest;
  readonly captureResponseText?: (text: string) => void;
  readonly captureCacheCompletion?: (completion: CachedCanonicalCompletion) => void;
  signal?: AbortSignal;
}

/**
 * Minimal provider adapter interface for executing a single admitted upstream attempt.
 */
export interface ProviderAdapter {
  readonly providerId: string;
  dispatch(request: ProviderDispatchRequest): Promise<NormalizedAttemptResult>;
}

/**
 * Internal synthetic dispatch interface for deterministic testing and fault injection
 * without external network calls.
 */
export interface SyntheticDispatcher {
  dispatch(request: ProviderDispatchRequest): Promise<NormalizedAttemptResult>;
}

/**
 * Recorded dispatch invocation captured by a dispatch spy.
 */
export interface DispatchSpyRecord {
  request: ProviderDispatchRequest;
  dispatchedAt: Date;
}

/**
 * Spy wrapper around a `SyntheticDispatcher` or `ProviderAdapter` that records all
 * dispatch calls so tests can assert zero dispatches on pre-dispatch failures.
 */
export interface DispatchSpy extends SyntheticDispatcher {
  readonly calls: readonly DispatchSpyRecord[];
  reset(): void;
}

export function createDispatchSpy(delegate: SyntheticDispatcher): DispatchSpy {
  const calls: DispatchSpyRecord[] = [];
  return {
    get calls(): readonly DispatchSpyRecord[] {
      return calls;
    },
    async dispatch(request: ProviderDispatchRequest): Promise<NormalizedAttemptResult> {
      calls.push({ request, dispatchedAt: new Date() });
      return delegate.dispatch(request);
    },
    reset(): void {
      calls.length = 0;
    },
  };
}

/**
 * Ownership contract for attempt finalization:
 * - `'gateway_runtime'` owns live in-process attempt settlement/interruption.
 * - `'recovery_worker'` owns stale `reserved` attempts after `hard_deadline_at`.
 */
export type AttemptFinalizationOwner = 'gateway_runtime' | 'recovery_worker';

export interface AttemptFinalizationOwnership {
  readonly attemptId: string;
  readonly orgId: string;
  readonly owner: AttemptFinalizationOwner;
  readonly gatewayInstanceId: string;
  readonly gatewayEpoch: bigint;
}

export interface AttemptFinalizer {
  finalizeAttempt(
    ownership: AttemptFinalizationOwnership,
    result: NormalizedAttemptResult,
  ): Promise<void>;
}
