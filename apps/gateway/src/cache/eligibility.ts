export const DEFAULT_MAX_CACHED_RESPONSE_BYTES = 256 * 1024;

export type ExactCacheIneligibleReason =
  | 'exact_cache_disabled'
  | 'store_payloads_disabled'
  | 'cache_control_no_store'
  | 'non_text_payload'
  | 'non_deterministic_sampling'
  | 'invalid_model_capability'
  | 'incomplete_response'
  | 'truncated_response'
  | 'response_too_large';

export type ExactCacheEligibilityResult =
  | { readonly eligible: true }
  | { readonly eligible: false; readonly reason: ExactCacheIneligibleReason };

export interface ExactCacheEligibilityContext {
  readonly exactCacheEnabled?: boolean;
  readonly storePayloads?: boolean;
  readonly cacheControlHeader?: string | readonly string[] | null | undefined;
  readonly isTextOnly?: boolean;
  readonly temperature?: number | null;
  readonly seed?: number | null;
  readonly seedSupported?: boolean;
  readonly validModelCapability?: boolean;
  readonly responseCompleted?: boolean;
  readonly finishReason?: string | null;
  readonly responseBytes?: number;
  readonly maxResponseBytes?: number;
}

function hasNoStoreDirective(header: string | readonly string[] | null | undefined): boolean {
  if (!header) return false;
  const raw: string = Array.isArray(header) ? header.join(',') : (header as string);
  return raw
    .split(',')
    .map((part: string) => part.trim().toLowerCase())
    .includes('no-store');
}

export function evaluateExactCacheEligibility(
  ctx: ExactCacheEligibilityContext,
): ExactCacheEligibilityResult {
  if (ctx.exactCacheEnabled !== true) {
    return { eligible: false, reason: 'exact_cache_disabled' };
  }
  if (ctx.storePayloads !== true) {
    return { eligible: false, reason: 'store_payloads_disabled' };
  }
  if (hasNoStoreDirective(ctx.cacheControlHeader)) {
    return { eligible: false, reason: 'cache_control_no_store' };
  }
  if (ctx.isTextOnly !== true) {
    return { eligible: false, reason: 'non_text_payload' };
  }

  const hasZeroTemp = ctx.temperature === 0;
  const hasSupportedSeed =
    ctx.seed !== null &&
    ctx.seed !== undefined &&
    Number.isInteger(ctx.seed) &&
    ctx.seedSupported === true;
  if (!hasZeroTemp && !hasSupportedSeed) {
    return { eligible: false, reason: 'non_deterministic_sampling' };
  }

  if (ctx.validModelCapability !== true) {
    return { eligible: false, reason: 'invalid_model_capability' };
  }

  if (ctx.responseCompleted !== undefined && ctx.responseCompleted !== true) {
    return { eligible: false, reason: 'incomplete_response' };
  }

  if (ctx.finishReason !== undefined && ctx.finishReason !== null && ctx.finishReason !== 'stop') {
    return { eligible: false, reason: 'truncated_response' };
  }

  if (ctx.responseBytes !== undefined) {
    const limit = ctx.maxResponseBytes ?? DEFAULT_MAX_CACHED_RESPONSE_BYTES;
    if (ctx.responseBytes < 0 || ctx.responseBytes > limit) {
      return { eligible: false, reason: 'response_too_large' };
    }
  }

  return { eligible: true };
}
