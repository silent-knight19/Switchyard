import { createHmac } from 'node:crypto';
import { CANONICAL_CACHE_SCHEMA_VERSION, canonicalizeJson } from './canonical-identity';

export interface SemanticContextHashInput {
  readonly orgId: string;
  readonly provider: string;
  readonly model: string;
  readonly modelVersion?: string | null;
  readonly systemInstructions?: unknown;
  readonly generationParams?: unknown;
  readonly maxTokens?: number | null;
  readonly responseFormat?: unknown;
  readonly tools?: unknown;
  readonly redactionPolicy?: string | null;
  readonly embeddingModelVersion?: string | null;
  readonly cacheSchemaVersion?: string;
}

/**
 * Computes a keyed SHA-256 HMAC over the canonicalized semantic cache context.
 */
export function computeSemanticContextHash(
  input: SemanticContextHashInput,
  secret: string | Buffer,
): string {
  if (
    (typeof secret === 'string' && secret.length === 0) ||
    (Buffer.isBuffer(secret) && secret.length === 0)
  ) {
    throw new Error('Semantic context HMAC secret must not be empty');
  }

  const canonicalPayload = {
    cacheSchemaVersion: input.cacheSchemaVersion ?? CANONICAL_CACHE_SCHEMA_VERSION,
    embeddingModelVersion: input.embeddingModelVersion ?? null,
    generationParams: input.generationParams ?? null,
    maxTokens: input.maxTokens ?? null,
    model: input.model,
    modelVersion: input.modelVersion ?? null,
    orgId: input.orgId,
    provider: input.provider,
    redactionPolicy: input.redactionPolicy ?? null,
    responseFormat: input.responseFormat ?? null,
    systemInstructions: input.systemInstructions ?? null,
    tools: input.tools ?? null,
  };

  const serialized = canonicalizeJson(canonicalPayload);
  return createHmac('sha256', secret).update(serialized, 'utf8').digest('hex');
}

export type SemanticCacheIneligibleReason =
  | 'semantic_cache_disabled'
  | 'store_payloads_disabled'
  | 'cache_control_no_store'
  | 'multi_turn_not_supported'
  | 'non_text_payload'
  | 'non_deterministic_sampling';

export type SemanticCacheEligibilityResult =
  | { readonly eligible: true }
  | { readonly eligible: false; readonly reason: SemanticCacheIneligibleReason };

export interface SemanticCacheEligibilityContext {
  readonly semanticCacheEnabled?: boolean;
  readonly storePayloads?: boolean;
  readonly cacheControlHeader?: string | readonly string[] | null | undefined;
  readonly isSingleTurn?: boolean;
  readonly isTextOnly?: boolean;
  readonly temperature?: number | null;
  readonly seed?: number | null;
  readonly seedSupported?: boolean;
}

function hasNoStoreDirective(header: string | readonly string[] | null | undefined): boolean {
  if (!header) return false;
  const raw = Array.isArray(header) ? header.join(',') : (header as string);
  return raw
    .split(',')
    .map((part) => part.trim().toLowerCase())
    .includes('no-store');
}

/**
 * Evaluates whether a request is eligible for semantic caching.
 * Only single-turn, text-only, deterministic requests with semantic caching
 * and payload storage enabled (and without Cache-Control: no-store) are eligible.
 */
export function evaluateSemanticEligibility(
  ctx: SemanticCacheEligibilityContext,
): SemanticCacheEligibilityResult {
  if (ctx.semanticCacheEnabled !== true) {
    return { eligible: false, reason: 'semantic_cache_disabled' };
  }
  if (ctx.storePayloads !== true) {
    return { eligible: false, reason: 'store_payloads_disabled' };
  }
  if (hasNoStoreDirective(ctx.cacheControlHeader)) {
    return { eligible: false, reason: 'cache_control_no_store' };
  }
  if (ctx.isSingleTurn !== true) {
    return { eligible: false, reason: 'multi_turn_not_supported' };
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

  return { eligible: true };
}

const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const URL_RE = /\bhttps?:\/\/[^\s<>"'`)\]]+/gi;
const FILE_PATH_RE =
  /(?:^|[\s(`'"])((?:\.{0,2}\/|[a-zA-Z]:\\)(?:[\w.-]+[/\\])*[\w.-]+|(?:[\w.-]+\/)+[\w.-]+\.[a-zA-Z0-9]{1,10})/g;
const VERSION_RE = /\bv?\d+\.\d+(?:\.\d+)*(?:-[0-9A-Za-z.-]+)?\b/g;
const ISO_OR_SLASH_DATE_RE = /\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}\/\d{1,2}\/\d{2,4})\b/g;
const MONTH_DATE_RE =
  /\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+\d{1,2}(?:st|nd|rd|th)?(?:,?\s+\d{2,4})?\b/gi;
const MONETARY_RE =
  /(?:[$€£¥₹]\s*\d+(?:,\d{3})*(?:\.\d+)?|\b\d+(?:,\d{3})*(?:\.\d+)?\s*(?:usd|eur|gbp|jpy|cad|aud|chf|inr)\b|\b(?:usd|eur|gbp|jpy|cad|aud|chf|inr)\s*\d+(?:,\d{3})*(?:\.\d+)?)/gi;
const QUANTITY_UNIT_RE =
  /\b\d+(?:\.\d+)?\s*(?:%|ms|s|sec|secs|second|seconds|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|kb|mb|gb|tb|b|bytes|px|em|rem|kg|g|mg|lb|lbs|km|m|cm|mm|mi|ft|requests|req|tokens|rpm|tpm)\b/gi;
const NUMBER_RE = /(?<![\w.-])-?\d+(?:,\d{3})*(?:\.\d+)?%?(?![\w.-])/g;
const CODE_SYMBOL_RE =
  /(?:`[^`]+`|\b[a-z]+(?:_[a-z0-9]+)+\b|\b[A-Z]+(?:_[A-Z0-9]+)+\b|\b[a-z][a-zA-Z0-9]*[A-Z][a-zA-Z0-9]*\b|\b[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)+\b|\b[a-zA-Z_]\w*\(\))/g;
const NEGATION_RE =
  /\b(?:not|never|no|without|don't|doesn't|didn't|won't|can't|cannot|isn't|aren't|wasn't|weren't|haven't|hasn't|hadn't|shouldn't|wouldn't|couldn't)\b/gi;
const OPPOSITE_INSTRUCTION_RE =
  /\b(?:enable|disable|asc|desc|include|exclude|allow|deny|add|remove)\b/gi;

function extractMatches(
  text: string,
  regex: RegExp,
  normalize: (match: string) => string = (m) => m.toLowerCase(),
  captureGroup?: number,
): string[] {
  const results: string[] = [];
  const re = new RegExp(regex.source, regex.flags);
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    const raw = captureGroup !== undefined ? match[captureGroup] : match[0];
    if (raw) {
      results.push(normalize(raw.trim()));
    }
  }
  results.sort();
  return results;
}

function arraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Deterministic hard-negative guards that reject semantic cache matches when
 * two prompts differ in material factual, structural, or polarity tokens.
 */
export function passesHardNegativeGuards(promptA: string, promptB: string): boolean {
  const checks: Array<[RegExp, ((m: string) => string)?, number?]> = [
    [UUID_RE],
    [URL_RE],
    [FILE_PATH_RE, (m) => m, 1],
    [VERSION_RE],
    [ISO_OR_SLASH_DATE_RE],
    [MONTH_DATE_RE, (m) => m.toLowerCase().replace(/\s+/g, ' ').replace(/,/g, '')],
    [MONETARY_RE, (m) => m.toLowerCase().replace(/[\s,]+/g, '')],
    [QUANTITY_UNIT_RE, (m) => m.toLowerCase().replace(/\s+/g, '')],
    [NUMBER_RE, (m) => m.replace(/,/g, '')],
    [CODE_SYMBOL_RE, (m) => m],
    [NEGATION_RE],
    [OPPOSITE_INSTRUCTION_RE],
  ];

  for (const [regex, normalize, captureGroup] of checks) {
    const a = extractMatches(promptA, regex, normalize, captureGroup);
    const b = extractMatches(promptB, regex, normalize, captureGroup);
    if (!arraysEqual(a, b)) {
      return false;
    }
  }

  return true;
}
