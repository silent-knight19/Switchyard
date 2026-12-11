import { describe, expect, it } from 'vitest';
import { resolveCachePolicy } from './cache-policy.js';

describe('SW-5.3.3 resolveCachePolicy', () => {
  it('defaults global kill switches to false and overrides per-key opt-ins', () => {
    const res = resolveCachePolicy(
      {},
      { exactCacheEnabled: true, semanticCacheEnabled: true, storePayloads: true },
    );
    expect(res).toEqual({
      exactReadEnabled: false,
      exactWriteEnabled: false,
      semanticReadEnabled: false,
      semanticWriteEnabled: false,
      lookupOrder: ['provider'],
      bypassReason: null,
    });
  });

  it('bypasses both read and write when storePayloads is false', () => {
    const res = resolveCachePolicy(
      { exactCacheGlobalEnabled: true, semanticCacheGlobalEnabled: true },
      { exactCacheEnabled: true, semanticCacheEnabled: true, storePayloads: false },
    );
    expect(res).toEqual({
      exactReadEnabled: false,
      exactWriteEnabled: false,
      semanticReadEnabled: false,
      semanticWriteEnabled: false,
      lookupOrder: ['provider'],
      bypassReason: 'store_payloads_disabled',
    });
  });

  it('bypasses both read and write when Cache-Control contains no-store', () => {
    const res = resolveCachePolicy(
      { exactCacheGlobalEnabled: true, semanticCacheGlobalEnabled: true },
      { exactCacheEnabled: true, semanticCacheEnabled: true, storePayloads: true },
      { 'Cache-Control': 'private, no-store, max-age=0' },
    );
    expect(res).toEqual({
      exactReadEnabled: false,
      exactWriteEnabled: false,
      semanticReadEnabled: false,
      semanticWriteEnabled: false,
      lookupOrder: ['provider'],
      bypassReason: 'cache_control_no_store',
    });
  });

  it('supports Headers-like get() and array header values for no-store', () => {
    const fromGet = resolveCachePolicy(
      { exactCacheGlobalEnabled: true },
      { exactCacheEnabled: true },
      { get: (name: string) => (name.toLowerCase() === 'cache-control' ? 'no-store' : null) },
    );
    expect(fromGet.bypassReason).toBe('cache_control_no_store');
    expect(fromGet.exactReadEnabled).toBe(false);

    const fromArray = resolveCachePolicy(
      { semanticCacheGlobalEnabled: true },
      { semanticCacheEnabled: true },
      { 'cache-control': ['no-cache', 'NO-STORE'] },
    );
    expect(fromArray.bypassReason).toBe('cache_control_no_store');
    expect(fromArray.semanticReadEnabled).toBe(false);
  });

  it('enforces exact -> semantic -> provider precedence', () => {
    const both = resolveCachePolicy(
      { exactCacheGlobalEnabled: true, semanticCacheGlobalEnabled: true },
      { exactCacheEnabled: true, semanticCacheEnabled: true },
    );
    expect(both).toEqual({
      exactReadEnabled: true,
      exactWriteEnabled: true,
      semanticReadEnabled: true,
      semanticWriteEnabled: true,
      lookupOrder: ['exact', 'semantic', 'provider'],
      bypassReason: null,
    });

    const exactOnly = resolveCachePolicy(
      { exactCacheGlobalEnabled: true, semanticCacheGlobalEnabled: true },
      { exactCacheEnabled: true, semanticCacheEnabled: false },
    );
    expect(exactOnly.lookupOrder).toEqual(['exact', 'provider']);

    const semanticOnly = resolveCachePolicy(
      { exactCacheGlobalEnabled: false, semanticCacheGlobalEnabled: true },
      { exactCacheEnabled: true, semanticCacheEnabled: true },
    );
    expect(semanticOnly.lookupOrder).toEqual(['semantic', 'provider']);
  });
});
