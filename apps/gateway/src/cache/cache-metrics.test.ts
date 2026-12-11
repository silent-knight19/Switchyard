import { describe, expect, it } from 'vitest';
import { CacheMetrics } from './cache-metrics.js';

describe('SW-5.3.3 CacheMetrics', () => {
  it('tracks exact, semantic, context, expiry, worker failure, and pruning counters', () => {
    const metrics = new CacheMetrics();
    metrics.recordExactHit();
    metrics.recordExactHit();
    metrics.recordExactMiss();
    metrics.recordSemanticHit();
    metrics.recordSemanticMiss();
    metrics.recordSemanticMiss();
    metrics.recordContextMismatch();
    metrics.recordExpiredEntry(3);
    metrics.recordEmbeddingWorkerFailure();
    metrics.recordPrunedEntries(5);

    const snap = metrics.snapshot();
    expect(snap.exactHits).toBe(2);
    expect(snap.exactMisses).toBe(1);
    expect(snap.semanticHits).toBe(1);
    expect(snap.semanticMisses).toBe(2);
    expect(snap.contextMismatches).toBe(1);
    expect(snap.expiredEntries).toBe(3);
    expect(snap.embeddingWorkerFailures).toBe(1);
    expect(snap.prunedEntries).toBe(5);
  });

  it('enforces bounded cardinality on bypasses, guard rejections, and lookup errors', () => {
    const metrics = new CacheMetrics();
    metrics.recordPolicyBypass('cache_control_no_store');
    metrics.recordPolicyBypass('raw-prompt-secret-leak');
    metrics.recordGuardRejection('similarity_below_threshold');
    metrics.recordGuardRejection('hmac-or-tenant-id-unbounded');
    metrics.recordLookupError('exact');
    metrics.recordLookupError('semantic');
    metrics.recordLookupError('unknown-layer');

    const snap = metrics.snapshot();
    expect(snap.policyBypasses.cache_control_no_store).toBe(1);
    expect(snap.policyBypasses.other).toBe(1);
    expect(Object.keys(snap.policyBypasses)).toHaveLength(5);

    expect(snap.guardRejections.similarity_below_threshold).toBe(1);
    expect(snap.guardRejections.other).toBe(1);
    expect(Object.keys(snap.guardRejections)).toHaveLength(5);

    expect(snap.lookupErrors.exact).toBe(1);
    expect(snap.lookupErrors.semantic).toBe(1);
    expect(snap.lookupErrors.other).toBe(1);
    expect(Object.keys(snap.lookupErrors)).toHaveLength(3);
  });

  it('records embedding duration histogram and queue depth gauge', () => {
    const metrics = new CacheMetrics([10, 50, 100]);
    metrics.recordEmbeddingDuration(5);
    metrics.recordEmbeddingDuration(50);
    metrics.recordEmbeddingDuration(250);
    metrics.recordEmbeddingDuration(-1);
    metrics.recordEmbeddingDuration(Number.NaN);
    metrics.setEmbeddingQueueDepth(12);

    const snap = metrics.snapshot();
    expect(snap.embeddingDurationMs.count).toBe(3);
    expect(snap.embeddingDurationMs.sumMs).toBe(305);
    expect(snap.embeddingDurationMs.counts).toEqual([1, 1, 0]);
    expect(snap.embeddingDurationMs.overflowCount).toBe(1);
    expect(snap.embeddingQueueDepth).toBe(12);

    metrics.setEmbeddingQueueDepth(-4);
    expect(metrics.snapshot().embeddingQueueDepth).toBe(0);
  });

  it('resets all counters, histogram, and gauge', () => {
    const metrics = new CacheMetrics();
    metrics.recordExactHit();
    metrics.recordPolicyBypass('global_disabled');
    metrics.recordEmbeddingDuration(12);
    metrics.setEmbeddingQueueDepth(4);
    metrics.reset();

    const snap = metrics.snapshot();
    expect(snap.exactHits).toBe(0);
    expect(snap.policyBypasses.global_disabled).toBe(0);
    expect(snap.embeddingDurationMs.count).toBe(0);
    expect(snap.embeddingQueueDepth).toBe(0);
  });
});
