export const DEFAULT_DURATION_BUCKETS_MS = [1, 5, 10, 25, 50, 100, 250, 500, 1000] as const;

export type CacheBypassMetricReason =
  | 'global_disabled'
  | 'key_disabled'
  | 'store_payloads_disabled'
  | 'cache_control_no_store'
  | 'other';

export type CacheLayer = 'exact' | 'semantic' | 'other';

export type GuardRejectionMetricReason =
  | 'similarity_below_threshold'
  | 'model_mismatch'
  | 'context_mismatch'
  | 'tool_call_present'
  | 'other';

export interface DurationHistogramSnapshot {
  readonly bucketsMs: readonly number[];
  readonly counts: readonly number[];
  readonly overflowCount: number;
  readonly count: number;
  readonly sumMs: number;
}

export interface CacheMetricsSnapshot {
  readonly exactHits: number;
  readonly exactMisses: number;
  readonly semanticHits: number;
  readonly semanticMisses: number;
  readonly policyBypasses: Readonly<Record<CacheBypassMetricReason, number>>;
  readonly contextMismatches: number;
  readonly guardRejections: Readonly<Record<GuardRejectionMetricReason, number>>;
  readonly expiredEntries: number;
  readonly lookupErrors: Readonly<Record<CacheLayer, number>>;
  readonly embeddingDurationMs: DurationHistogramSnapshot;
  readonly embeddingQueueDepth: number;
  readonly embeddingWorkerFailures: number;
  readonly prunedEntries: number;
}

const BYPASS_REASONS: readonly CacheBypassMetricReason[] = [
  'global_disabled',
  'key_disabled',
  'store_payloads_disabled',
  'cache_control_no_store',
  'other',
];

const GUARD_REASONS: readonly GuardRejectionMetricReason[] = [
  'similarity_below_threshold',
  'model_mismatch',
  'context_mismatch',
  'tool_call_present',
  'other',
];

const CACHE_LAYERS: readonly CacheLayer[] = ['exact', 'semantic', 'other'];

function initRecord<K extends string>(keys: readonly K[]): Record<K, number> {
  const out = {} as Record<K, number>;
  for (const k of keys) {
    out[k] = 0;
  }
  return out;
}

/**
 * Bounded-cardinality metrics collector for exact and semantic caching.
 * Never accepts or stores raw prompts, HMACs, tenant IDs, or credentials.
 */
export class CacheMetrics {
  private exactHits = 0;
  private exactMisses = 0;
  private semanticHits = 0;
  private semanticMisses = 0;
  private policyBypasses = initRecord(BYPASS_REASONS);
  private contextMismatches = 0;
  private guardRejections = initRecord(GUARD_REASONS);
  private expiredEntries = 0;
  private lookupErrors = initRecord(CACHE_LAYERS);
  private readonly bucketsMs: readonly number[];
  private bucketCounts: number[];
  private overflowCount = 0;
  private durationCount = 0;
  private durationSumMs = 0;
  private embeddingQueueDepth = 0;
  private embeddingWorkerFailures = 0;
  private prunedEntries = 0;

  constructor(bucketsMs: readonly number[] = DEFAULT_DURATION_BUCKETS_MS) {
    this.bucketsMs = [...bucketsMs].sort((a, b) => a - b);
    this.bucketCounts = new Array<number>(this.bucketsMs.length).fill(0);
  }

  recordExactHit(): void {
    this.exactHits += 1;
  }

  recordExactMiss(): void {
    this.exactMisses += 1;
  }

  recordSemanticHit(): void {
    this.semanticHits += 1;
  }

  recordSemanticMiss(): void {
    this.semanticMisses += 1;
  }

  recordPolicyBypass(reason: string): void {
    const key: CacheBypassMetricReason = (BYPASS_REASONS as readonly string[]).includes(reason)
      ? (reason as CacheBypassMetricReason)
      : 'other';
    this.policyBypasses[key] += 1;
  }

  recordContextMismatch(): void {
    this.contextMismatches += 1;
  }

  recordGuardRejection(reason: string): void {
    const key: GuardRejectionMetricReason = (GUARD_REASONS as readonly string[]).includes(reason)
      ? (reason as GuardRejectionMetricReason)
      : 'other';
    this.guardRejections[key] += 1;
  }

  recordExpiredEntry(count = 1): void {
    if (count > 0 && Number.isFinite(count)) {
      this.expiredEntries += Math.floor(count);
    }
  }

  recordLookupError(layer: string): void {
    const key: CacheLayer = (CACHE_LAYERS as readonly string[]).includes(layer)
      ? (layer as CacheLayer)
      : 'other';
    this.lookupErrors[key] += 1;
  }

  recordEmbeddingDuration(durationMs: number): void {
    if (!Number.isFinite(durationMs) || durationMs < 0) return;
    this.durationCount += 1;
    this.durationSumMs += durationMs;
    for (let i = 0; i < this.bucketsMs.length; i += 1) {
      if (durationMs <= this.bucketsMs[i]!) {
        this.bucketCounts[i]! += 1;
        return;
      }
    }
    this.overflowCount += 1;
  }

  setEmbeddingQueueDepth(depth: number): void {
    if (!Number.isFinite(depth) || depth < 0) {
      this.embeddingQueueDepth = 0;
      return;
    }
    this.embeddingQueueDepth = Math.floor(depth);
  }

  recordEmbeddingWorkerFailure(): void {
    this.embeddingWorkerFailures += 1;
  }

  recordPrunedEntries(count = 1): void {
    if (count > 0 && Number.isFinite(count)) {
      this.prunedEntries += Math.floor(count);
    }
  }

  snapshot(): CacheMetricsSnapshot {
    return {
      exactHits: this.exactHits,
      exactMisses: this.exactMisses,
      semanticHits: this.semanticHits,
      semanticMisses: this.semanticMisses,
      policyBypasses: { ...this.policyBypasses },
      contextMismatches: this.contextMismatches,
      guardRejections: { ...this.guardRejections },
      expiredEntries: this.expiredEntries,
      lookupErrors: { ...this.lookupErrors },
      embeddingDurationMs: {
        bucketsMs: [...this.bucketsMs],
        counts: [...this.bucketCounts],
        overflowCount: this.overflowCount,
        count: this.durationCount,
        sumMs: this.durationSumMs,
      },
      embeddingQueueDepth: this.embeddingQueueDepth,
      embeddingWorkerFailures: this.embeddingWorkerFailures,
      prunedEntries: this.prunedEntries,
    };
  }

  reset(): void {
    this.exactHits = 0;
    this.exactMisses = 0;
    this.semanticHits = 0;
    this.semanticMisses = 0;
    this.policyBypasses = initRecord(BYPASS_REASONS);
    this.contextMismatches = 0;
    this.guardRejections = initRecord(GUARD_REASONS);
    this.expiredEntries = 0;
    this.lookupErrors = initRecord(CACHE_LAYERS);
    this.bucketCounts = new Array<number>(this.bucketsMs.length).fill(0);
    this.overflowCount = 0;
    this.durationCount = 0;
    this.durationSumMs = 0;
    this.embeddingQueueDepth = 0;
    this.embeddingWorkerFailures = 0;
    this.prunedEntries = 0;
  }
}
