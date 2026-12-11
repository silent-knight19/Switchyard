import {
  computeCanonicalRequestHmac,
  type CanonicalRequestIdentityInput,
} from './canonical-identity.js';
import {
  evaluateExactCacheEligibility,
  type ExactCacheEligibilityContext,
  type ExactCacheIneligibleReason,
} from './eligibility.js';

export interface CachedCanonicalCompletion {
  readonly model: string;
  readonly text: string;
  readonly finishReason?: string;
  readonly usage?: {
    readonly inputTokens: number;
    readonly outputTokens: number;
  };
}

export interface StoreExactCacheEntry {
  readonly orgId: string;
  readonly requestHmac: string;
  readonly model: string;
  readonly completion: CachedCanonicalCompletion;
  readonly responseBytes: number;
}

export interface RecordExactHitInput {
  readonly requestId: string;
  readonly orgId: string;
  readonly virtualKeyId: string;
  readonly model: string;
  readonly requestHmac: string;
}

export interface ExactCacheStore {
  lookupExactCache(orgId: string, requestHmac: string): Promise<CachedCanonicalCompletion | null>;
  storeExactCache(entry: StoreExactCacheEntry): Promise<void>;
  recordExactHitLogicalRequest(input: RecordExactHitInput): Promise<void>;
}

export interface GatewayHealthGuard {
  isHealthy(): boolean;
}

export class ExactCacheFailClosedError extends Error {
  readonly code = 'EXACT_CACHE_FAIL_CLOSED';
  constructor(message = 'Gateway is fenced or accounting is unhealthy') {
    super(message);
    this.name = 'ExactCacheFailClosedError';
  }
}

export type ExactCacheLookupResult =
  | {
      readonly status: 'hit';
      readonly requestHmac: string;
      readonly completion: CachedCanonicalCompletion;
    }
  | {
      readonly status: 'miss';
      readonly requestHmac: string;
    }
  | {
      readonly status: 'ineligible';
      readonly reason: ExactCacheIneligibleReason;
    };

export interface ExactCacheLookupParams {
  readonly requestId: string;
  readonly virtualKeyId: string;
  readonly identity: CanonicalRequestIdentityInput;
  readonly eligibility: ExactCacheEligibilityContext;
}

export interface ExactCacheStoreParams {
  readonly identity: CanonicalRequestIdentityInput;
  readonly eligibility: ExactCacheEligibilityContext;
  readonly completion: CachedCanonicalCompletion;
}

export function buildCanonicalJsonResponse(
  id: string,
  created: number,
  completion: CachedCanonicalCompletion,
): Record<string, unknown> {
  const usage = completion.usage
    ? {
        prompt_tokens: completion.usage.inputTokens,
        completion_tokens: completion.usage.outputTokens,
        total_tokens: completion.usage.inputTokens + completion.usage.outputTokens,
      }
    : undefined;

  return {
    id,
    object: 'chat.completion',
    created,
    model: completion.model,
    choices: [
      {
        index: 0,
        message: { role: 'assistant', content: completion.text },
        finish_reason: completion.finishReason ?? 'stop',
      },
    ],
    ...(usage ? { usage } : {}),
  };
}

export function buildCanonicalSseChunks(
  id: string,
  created: number,
  completion: CachedCanonicalCompletion,
): string[] {
  const chunkBase = { id, created, model: completion.model, object: 'chat.completion.chunk' };
  const chunks: string[] = [
    `data: ${JSON.stringify({
      ...chunkBase,
      choices: [{ index: 0, delta: { content: completion.text }, finish_reason: null }],
    })}\n\n`,
  ];

  chunks.push(
    `data: ${JSON.stringify({
      ...chunkBase,
      choices: [{ index: 0, delta: {}, finish_reason: completion.finishReason ?? 'stop' }],
    })}\n\n`,
  );

  if (completion.usage) {
    chunks.push(
      `data: ${JSON.stringify({
        ...chunkBase,
        choices: [],
        usage: {
          prompt_tokens: completion.usage.inputTokens,
          completion_tokens: completion.usage.outputTokens,
          total_tokens: completion.usage.inputTokens + completion.usage.outputTokens,
        },
      })}\n\n`,
    );
  }

  chunks.push('data: [DONE]\n\n');
  return chunks;
}

export class ExactCacheService {
  constructor(
    private readonly store: ExactCacheStore,
    private readonly hmacSecret: string | Buffer,
    private readonly healthGuard: GatewayHealthGuard,
  ) {}

  private assertHealthy(): void {
    if (!this.healthGuard.isHealthy()) {
      throw new ExactCacheFailClosedError();
    }
  }

  async lookupAndRecordHit(params: ExactCacheLookupParams): Promise<ExactCacheLookupResult> {
    this.assertHealthy();

    const eligibility = evaluateExactCacheEligibility(params.eligibility);
    if (!eligibility.eligible) {
      return { status: 'ineligible', reason: eligibility.reason };
    }

    const requestHmac = computeCanonicalRequestHmac(params.identity, this.hmacSecret);
    const cached = await this.store.lookupExactCache(params.identity.orgId, requestHmac);
    this.assertHealthy();
    if (!cached) {
      return { status: 'miss', requestHmac };
    }

    await this.store.recordExactHitLogicalRequest({
      requestId: params.requestId,
      orgId: params.identity.orgId,
      virtualKeyId: params.virtualKeyId,
      model: cached.model,
      requestHmac,
    });

    return {
      status: 'hit',
      requestHmac,
      completion: cached,
    };
  }

  async storeIfEligible(params: ExactCacheStoreParams): Promise<boolean> {
    this.assertHealthy();

    if (params.eligibility.responseCompleted !== true) return false;

    const responseBytes = Buffer.byteLength(JSON.stringify(params.completion), 'utf8');
    const eligibility = evaluateExactCacheEligibility({
      ...params.eligibility,
      responseBytes,
    });
    if (!eligibility.eligible) {
      return false;
    }

    const requestHmac = computeCanonicalRequestHmac(params.identity, this.hmacSecret);
    await this.store.storeExactCache({
      orgId: params.identity.orgId,
      requestHmac,
      model: params.completion.model,
      completion: params.completion,
      responseBytes,
    });
    return true;
  }
}
