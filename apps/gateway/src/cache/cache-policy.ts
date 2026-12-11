export interface CacheGlobalConfig {
  readonly exactCacheGlobalEnabled?: boolean;
  readonly semanticCacheGlobalEnabled?: boolean;
}

export interface CacheKeyPolicy {
  readonly exactCacheEnabled?: boolean;
  readonly semanticCacheEnabled?: boolean;
  readonly storePayloads?: boolean;
}

export type CacheHeaderMap =
  | Record<string, string | readonly string[] | undefined>
  | { get(name: string): string | null }
  | null
  | undefined;

export type CacheLookupStep = 'exact' | 'semantic' | 'provider';

export type CachePolicyBypassReason =
  | 'store_payloads_disabled'
  | 'cache_control_no_store';

export interface CachePolicyResolution {
  readonly exactReadEnabled: boolean;
  readonly exactWriteEnabled: boolean;
  readonly semanticReadEnabled: boolean;
  readonly semanticWriteEnabled: boolean;
  readonly lookupOrder: readonly CacheLookupStep[];
  readonly bypassReason: CachePolicyBypassReason | null;
}

function getCacheControlHeader(headers: CacheHeaderMap): string | readonly string[] | null {
  if (!headers) return null;
  if (typeof (headers as { get?: unknown }).get === 'function') {
    return (headers as { get(name: string): string | null }).get('cache-control');
  }
  const record = headers as Record<string, string | readonly string[] | undefined>;
  for (const [key, value] of Object.entries(record)) {
    if (key.toLowerCase() === 'cache-control' && value !== undefined) {
      return value;
    }
  }
  return null;
}

function hasNoStoreDirective(header: string | readonly string[] | null): boolean {
  if (!header) return false;
  const raw = Array.isArray(header) ? header.join(',') : (header as string);
  return raw
    .split(',')
    .map((part) => part.trim().toLowerCase())
    .includes('no-store');
}

/**
 * Resolves effective cache read/write policy and lookup precedence.
 * - Global kill switches default to false and override per-key opt-ins.
 * - `storePayloads === false` or `Cache-Control: no-store` bypasses both read and write.
 * - Precedence is always exact -> semantic -> provider.
 */
export function resolveCachePolicy(
  config: CacheGlobalConfig | null | undefined,
  keyPolicy: CacheKeyPolicy | null | undefined,
  headers?: CacheHeaderMap,
): CachePolicyResolution {
  if (keyPolicy?.storePayloads === false) {
    return {
      exactReadEnabled: false,
      exactWriteEnabled: false,
      semanticReadEnabled: false,
      semanticWriteEnabled: false,
      lookupOrder: ['provider'],
      bypassReason: 'store_payloads_disabled',
    };
  }

  if (hasNoStoreDirective(getCacheControlHeader(headers))) {
    return {
      exactReadEnabled: false,
      exactWriteEnabled: false,
      semanticReadEnabled: false,
      semanticWriteEnabled: false,
      lookupOrder: ['provider'],
      bypassReason: 'cache_control_no_store',
    };
  }

  const exactGlobal = config?.exactCacheGlobalEnabled === true;
  const semanticGlobal = config?.semanticCacheGlobalEnabled === true;

  const exactEnabled = exactGlobal && keyPolicy?.exactCacheEnabled === true;
  const semanticEnabled = semanticGlobal && keyPolicy?.semanticCacheEnabled === true;

  const lookupOrder: CacheLookupStep[] = [];
  if (exactEnabled) lookupOrder.push('exact');
  if (semanticEnabled) lookupOrder.push('semantic');
  lookupOrder.push('provider');

  return {
    exactReadEnabled: exactEnabled,
    exactWriteEnabled: exactEnabled,
    semanticReadEnabled: semanticEnabled,
    semanticWriteEnabled: semanticEnabled,
    lookupOrder,
    bypassReason: null,
  };
}
