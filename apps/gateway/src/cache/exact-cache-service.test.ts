import { describe, expect, it, vi } from 'vitest';
import {
  ExactCacheFailClosedError,
  ExactCacheService,
  buildCanonicalJsonResponse,
  buildCanonicalSseChunks,
  type CachedCanonicalCompletion,
  type ExactCacheStore,
  type RecordExactHitInput,
  type StoreExactCacheEntry,
} from './exact-cache-service.js';
import type { CanonicalRequestIdentityInput } from './canonical-identity.js';
import type { ExactCacheEligibilityContext } from './eligibility.js';

const SECRET = 'exact-cache-test-secret';

function makeIdentity(): CanonicalRequestIdentityInput {
  return {
    orgId: 'org-1',
    provider: 'openai',
    model: 'gpt-4o-mini',
    messages: [{ role: 'user', content: 'ping' }],
    temperature: 0,
  };
}

function makeEligibility(): ExactCacheEligibilityContext {
  return {
    exactCacheEnabled: true,
    storePayloads: true,
    isTextOnly: true,
    temperature: 0,
    validModelCapability: true,
    responseCompleted: true,
  };
}

function createMemoryStore(initial?: CachedCanonicalCompletion | null) {
  const entries = new Map<string, StoreExactCacheEntry>();
  const hitRecords: RecordExactHitInput[] = [];

  const store: ExactCacheStore = {
    async lookupExactCache(orgId, requestHmac) {
      if (initial !== undefined) return initial;
      return entries.get(`${orgId}:${requestHmac}`)?.completion ?? null;
    },
    async storeExactCache(entry) {
      entries.set(`${entry.orgId}:${entry.requestHmac}`, entry);
    },
    async recordExactHitLogicalRequest(input) {
      hitRecords.push(input);
    },
  };

  return { store, entries, hitRecords };
}

describe('SW-5.1.4 ExactCacheService', () => {
  it('records durable logical request with exact_hit and returns cached completion on hit', async () => {
    const cached: CachedCanonicalCompletion = {
      model: 'gpt-4o-mini',
      text: 'pong',
      usage: { inputTokens: 5, outputTokens: 1 },
    };
    const { store, hitRecords } = createMemoryStore(cached);
    const service = new ExactCacheService(store, SECRET, { isHealthy: () => true });

    const result = await service.lookupAndRecordHit({
      requestId: 'req-1',
      virtualKeyId: 'vk-1',
      identity: makeIdentity(),
      eligibility: makeEligibility(),
    });

    expect(result.status).toBe('hit');
    if (result.status === 'hit') {
      expect(result.completion).toEqual(cached);
    }
    expect(hitRecords).toHaveLength(1);
    expect(hitRecords[0]).toMatchObject({
      requestId: 'req-1',
      orgId: 'org-1',
      virtualKeyId: 'vk-1',
      model: 'gpt-4o-mini',
    });
  });

  it('returns miss when no cached entry exists and stores after successful completion', async () => {
    const { store, entries, hitRecords } = createMemoryStore();
    const service = new ExactCacheService(store, SECRET, { isHealthy: () => true });

    const lookup = await service.lookupAndRecordHit({
      requestId: 'req-2',
      virtualKeyId: 'vk-1',
      identity: makeIdentity(),
      eligibility: makeEligibility(),
    });
    expect(lookup.status).toBe('miss');
    expect(hitRecords).toHaveLength(0);

    const stored = await service.storeIfEligible({
      identity: makeIdentity(),
      eligibility: makeEligibility(),
      completion: { model: 'gpt-4o-mini', text: 'pong' },
    });
    expect(stored).toBe(true);
    expect(entries.size).toBe(1);

    const secondLookup = await service.lookupAndRecordHit({
      requestId: 'req-3',
      virtualKeyId: 'vk-1',
      identity: makeIdentity(),
      eligibility: makeEligibility(),
    });
    expect(secondLookup.status).toBe('hit');
    expect(hitRecords).toHaveLength(1);
  });

  it('does not store incomplete or ineligible responses', async () => {
    const { store, entries } = createMemoryStore();
    const service = new ExactCacheService(store, SECRET, { isHealthy: () => true });

    const stored = await service.storeIfEligible({
      identity: makeIdentity(),
      eligibility: { ...makeEligibility(), responseCompleted: false },
      completion: { model: 'gpt-4o-mini', text: 'partial' },
    });
    expect(stored).toBe(false);
    expect(entries.size).toBe(0);
  });

  it('requires explicit successful completion before storing', async () => {
    const { store, entries } = createMemoryStore();
    const service = new ExactCacheService(store, SECRET, { isHealthy: () => true });
    const eligibility: ExactCacheEligibilityContext = {
      exactCacheEnabled: true,
      storePayloads: true,
      isTextOnly: true,
      temperature: 0,
      validModelCapability: true,
    };
    expect(
      await service.storeIfEligible({
        identity: makeIdentity(),
        eligibility,
        completion: { model: 'gpt-4o-mini', text: 'unverified' },
      }),
    ).toBe(false);
    expect(entries.size).toBe(0);
  });

  it('fails closed when gateway is fenced or accounting is unhealthy', async () => {
    const { store } = createMemoryStore();
    const lookupSpy = vi.spyOn(store, 'lookupExactCache');
    const service = new ExactCacheService(store, SECRET, { isHealthy: () => false });

    await expect(
      service.lookupAndRecordHit({
        requestId: 'req-4',
        virtualKeyId: 'vk-1',
        identity: makeIdentity(),
        eligibility: makeEligibility(),
      }),
    ).rejects.toThrow(ExactCacheFailClosedError);

    await expect(
      service.storeIfEligible({
        identity: makeIdentity(),
        eligibility: makeEligibility(),
        completion: { model: 'gpt-4o-mini', text: 'pong' },
      }),
    ).rejects.toThrow(ExactCacheFailClosedError);

    expect(lookupSpy).not.toHaveBeenCalled();
  });

  it('reconstructs canonical JSON and SSE responses', () => {
    const completion: CachedCanonicalCompletion = {
      model: 'gpt-4o-mini',
      text: 'hello',
      usage: { inputTokens: 3, outputTokens: 2 },
    };

    const json = buildCanonicalJsonResponse('chatcmpl-1', 1700000000, completion);
    expect(json).toEqual({
      id: 'chatcmpl-1',
      object: 'chat.completion',
      created: 1700000000,
      model: 'gpt-4o-mini',
      choices: [
        { index: 0, message: { role: 'assistant', content: 'hello' }, finish_reason: 'stop' },
      ],
      usage: { prompt_tokens: 3, completion_tokens: 2, total_tokens: 5 },
    });

    const sse = buildCanonicalSseChunks('chatcmpl-1', 1700000000, completion);
    expect(sse).toHaveLength(4);
    expect(sse[0]).toContain('"content":"hello"');
    expect(sse[1]).toContain('"finish_reason":"stop"');
    expect(sse[2]).toContain('"total_tokens":5');
    expect(sse[3]).toBe('data: [DONE]\n\n');
  });
});
