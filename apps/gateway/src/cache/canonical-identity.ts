import { createHmac } from 'node:crypto';

export const CANONICAL_CACHE_SCHEMA_VERSION = '1';

export interface CanonicalMessageInput {
  readonly role: string;
  readonly content: unknown;
  readonly name?: string | null;
  readonly tool_call_id?: string | null;
  readonly tool_calls?: unknown;
}

export interface CanonicalRequestIdentityInput {
  readonly orgId: string;
  readonly provider: string;
  readonly model: string;
  readonly modelVersion?: string | null;
  readonly capabilityVersion?: string | null;
  readonly messages: readonly CanonicalMessageInput[];
  readonly systemInstructions?: unknown;
  readonly developerInstructions?: unknown;
  readonly tools?: unknown;
  readonly toolPolicy?: unknown;
  readonly responseFormat?: unknown;
  readonly maxTokens?: number | null;
  readonly temperature?: number | null;
  readonly seed?: number | null;
  readonly redactionPolicy?: string | null;
  readonly redactionVersion?: string | null;
  readonly privacyPolicy?: {
    readonly storePayloads: boolean;
    readonly piiRedactionEnabled: boolean;
  } | null;
  readonly cacheSchemaVersion?: string;
}

/**
 * Deterministically serializes a JSON-compatible value:
 * - Object keys are sorted lexicographically so property order never affects output.
 * - Array element order is preserved so sequence order remains significant.
 * - Undefined object properties are omitted; undefined array elements become null.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      return 'null';
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (typeof value === 'string' || typeof value === 'boolean') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? 'null' : canonicalizeJson(item)));
    return `[${items.join(',')}]`;
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    const entries: string[] = [];
    for (const key of keys) {
      const prop = record[key];
      if (prop === undefined) {
        continue;
      }
      entries.push(`${JSON.stringify(key)}:${canonicalizeJson(prop)}`);
    }
    return `{${entries.join(',')}}`;
  }
  throw new TypeError(`Unsupported value type in canonical JSON: ${typeof value}`);
}

/**
 * Computes a keyed SHA-256 HMAC over the canonicalized pre-redaction request identity
 * in memory. The pre-redaction prompt is never persisted.
 */
export function computeCanonicalRequestHmac(
  input: CanonicalRequestIdentityInput,
  secret: string | Buffer,
): string {
  if (
    (typeof secret === 'string' && secret.length === 0) ||
    (Buffer.isBuffer(secret) && secret.length === 0)
  ) {
    throw new Error('Canonical request HMAC secret must not be empty');
  }

  const canonicalPayload = {
    cacheSchemaVersion: input.cacheSchemaVersion ?? CANONICAL_CACHE_SCHEMA_VERSION,
    capabilityVersion: input.capabilityVersion ?? null,
    developerInstructions: input.developerInstructions ?? null,
    maxTokens: input.maxTokens ?? null,
    messages: input.messages,
    model: input.model,
    modelVersion: input.modelVersion ?? null,
    orgId: input.orgId,
    privacyPolicy: input.privacyPolicy ?? null,
    provider: input.provider,
    redactionPolicy: input.redactionPolicy ?? null,
    redactionVersion: input.redactionVersion ?? null,
    responseFormat: input.responseFormat ?? null,
    seed: input.seed ?? null,
    systemInstructions: input.systemInstructions ?? null,
    temperature: input.temperature ?? null,
    toolPolicy: input.toolPolicy ?? null,
    tools: input.tools ?? null,
  };

  const serialized = canonicalizeJson(canonicalPayload);
  return createHmac('sha256', secret).update(serialized, 'utf8').digest('hex');
}
