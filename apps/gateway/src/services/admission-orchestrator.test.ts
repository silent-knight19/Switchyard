import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  GEMINI_FLASH_LITE_MODEL,
  GROQ_LLAMA_70B_MODEL,
  OPENAI_CHAT_MODEL,
  calculateTokenCostMicrodollars,
} from '@switchyard/shared';
import type pg from 'pg';
import type { Redis } from 'ioredis';
import { createDispatchSpy } from '../providers/contracts.js';
import { createRuntimeResponseSource } from '../providers/runtime-dispatch.js';
import type { OpenSyntheticResponse } from '../proxy/chat-transport.js';

const reserveBudgetMock = vi.fn();
const renewLeaseMock = vi.fn();
const completeStreamMock = vi.fn();
const cancelReservationMock = vi.fn();
const admitLogicalRequestMock = vi.fn();
const finalizeLogicalRequestMock = vi.fn();
const verifyAdmissionFencingMock = vi.fn();
const verifyGlobalAdmissionStateMock = vi.fn();

vi.mock('../lua/accounting.js', () => ({
  reserveBudget: (...args: unknown[]) => reserveBudgetMock(...args),
  renewLease: (...args: unknown[]) => renewLeaseMock(...args),
  completeStream: (...args: unknown[]) => completeStreamMock(...args),
  cancelReservation: (...args: unknown[]) => cancelReservationMock(...args),
}));

vi.mock('../db/logical-requests.js', () => ({
  admitLogicalRequest: (...args: unknown[]) => admitLogicalRequestMock(...args),
  finalizeLogicalRequest: (...args: unknown[]) => finalizeLogicalRequestMock(...args),
}));

vi.mock('../db/admission-fencing.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../db/admission-fencing.js')>();
  return {
    ...actual,
    verifyAdmissionFencing: (...args: unknown[]) => verifyAdmissionFencingMock(...args),
  };
});

vi.mock('../redis/safety.js', () => ({
  verifyGlobalAdmissionState: (...args: unknown[]) => verifyGlobalAdmissionStateMock(...args),
}));

import { AdmissionOrchestrator } from './admission-orchestrator.js';

interface RecordedPgAttempt {
  attemptId: string;
  requestId: string;
  attemptNumber: number;
  provider: string;
  model: string;
  estimatedCostMicrodollars: string;
  status: string;
}

function createFakePool(attempts: RecordedPgAttempt[]) {
  const query = vi.fn(
    async (sqlOrConfig: string | { text: string; values?: unknown[] }, rawParams?: unknown[]) => {
      const sql = typeof sqlOrConfig === 'string' ? sqlOrConfig : sqlOrConfig.text;
      const params = typeof sqlOrConfig === 'string' ? rawParams : sqlOrConfig.values;
      if (sql.trim() === 'COMMIT') {
        return { command: 'COMMIT', rows: [], rowCount: 0 };
      }
      if (sql.trim() === 'BEGIN') {
        return { command: 'BEGIN', rows: [], rowCount: 0 };
      }
      if (sql.includes('SELECT monthly_budget_microdollars')) {
        return { rows: [{ budget: '1000000' }] };
      }
      if (sql.includes('INSERT INTO public.provider_attempts')) {
        attempts.push({
          attemptId: String(params?.[0]),
          requestId: String(params?.[1]),
          provider: String(params?.[7]),
          model: String(params?.[8]),
          estimatedCostMicrodollars: String(params?.[9]),
          attemptNumber: Number(params?.[11]),
          status: 'reserved',
        });
        return { rows: [], rowCount: 1 };
      }
      if (sql.includes('SELECT gateway_epoch::text FROM public.gateway_control')) {
        return { rows: [{ gateway_epoch: '1' }] };
      }
      if (sql.includes('FROM public.provider_attempts')) {
        const attemptId = String(params?.[0]);
        const found = attempts.find((a) => a.attemptId === attemptId);
        return {
          rows: found
            ? [
                {
                  billing_period: '2026-12',
                  request_id: found.requestId,
                  provider: found.provider,
                  model: found.model,
                  estimated_cost_microdollars: found.estimatedCostMicrodollars,
                },
              ]
            : [],
        };
      }
      return { rows: [], rowCount: 0 };
    },
  );

  const client = { query, release: vi.fn() };
  return {
    connect: vi.fn(async () => client),
    query,
  } as unknown as pg.Pool;
}

function createFakeRedis(
  options: {
    openCircuits?: Set<string>;
    saturatedConcurrencyKeys?: Set<string>;
  } = {},
) {
  const evalCalls: Array<{ keys: string[]; args: unknown[] }> = [];
  const activeConcurrency = new Map<string, Set<string>>();

  const redis = {
    mget: vi.fn(async () => ['gen-org-1', 'ready']),
    eval: vi.fn(async (script: string, numKeys: number, ...rest: unknown[]) => {
      const keys = rest.slice(0, numKeys).map(String);
      const args = rest.slice(numKeys);
      evalCalls.push({ keys, args });

      if (script.includes('provider-circuit') || keys[0]?.startsWith('provider-circuit:')) {
        if (
          script.includes("redis.call('HGET', KEYS[1], 'openUntil')") &&
          !script.includes('HINCRBY')
        ) {
          return options.openCircuits?.has(keys[0]!) ? 'OPEN' : 'CLOSED';
        }
        return null;
      }

      if (script.includes('ZCOUNT')) {
        const leaseId = String(args[1]);
        for (let i = 0; i < keys.length; i += 1) {
          const key = keys[i]!;
          const limit = Number(args[i + 2]);
          const current = activeConcurrency.get(key)?.size ?? 0;
          if (options.saturatedConcurrencyKeys?.has(key) || current >= limit) {
            return [0, i + 1];
          }
        }
        for (const key of keys) {
          let set = activeConcurrency.get(key);
          if (!set) {
            set = new Set();
            activeConcurrency.set(key, set);
          }
          set.add(leaseId);
        }
        return [1, 0];
      }

      if (script.includes('ZREM')) {
        const leaseId = String(args[0]);
        let removed = 0;
        for (const key of keys) {
          if (activeConcurrency.get(key)?.delete(leaseId)) {
            removed += 1;
          }
        }
        return removed > 0 ? 1 : 0;
      }

      // Rate limiters (RPM / TPM)
      return [1, 0];
    }),
  } as unknown as Redis;

  return { redis, evalCalls, activeConcurrency };
}

function makeProviderTransport(
  provider: string,
  modelId: string,
  actualCostMicrodollars: bigint,
  failRetryable = false,
): OpenSyntheticResponse {
  return vi.fn(async () => {
    if (failRetryable) {
      throw new Error(`${provider} transient failure`);
    }
    return {
      contentType: 'application/json',
      bytes: (async function* () {
        yield new TextEncoder().encode(
          JSON.stringify({ kind: 'completed', text: `ok:${provider}` }),
        );
      })(),
      attempt: {
        provider,
        model: modelId,
        outcome: 'completed' as const,
        httpStatus: 200,
        tokensIn: 10,
        tokensOut: 20,
        durationMs: 5,
        actualCostMicrodollars,
        errorCode: null,
      },
    };
  }) as unknown as OpenSyntheticResponse;
}

describe('P5-F08: Provider resolution, accounting, circuit breaker, concurrency, and fallback', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    verifyGlobalAdmissionStateMock.mockResolvedValue({ generation: 'gen-global-1' });
    verifyAdmissionFencingMock.mockResolvedValue(undefined);
    reserveBudgetMock.mockResolvedValue({ status: 'RESERVED' });
    renewLeaseMock.mockResolvedValue({ status: 'RENEWED' });
    completeStreamMock.mockResolvedValue({ status: 'PENDING_SETTLE' });
    cancelReservationMock.mockResolvedValue({ status: 'CANCELLED' });
    admitLogicalRequestMock.mockImplementation(async (_pool, input) => ({
      requestId: input.requestId,
      billingPeriod: '2026-12',
    }));
    finalizeLogicalRequestMock.mockImplementation(async (_pool, input) => ({
      request: {
        requestId: input.requestId,
        status: input.status,
        finalProvider: input.finalProvider,
        finalModel: input.finalModel,
        attemptCount: input.attemptCount,
      },
    }));
  });

  const ORG_ID = '11111111-1111-4111-8111-111111111111';
  const VK_ID = '66666666-6666-4666-8666-666666666667';

  function baseInput(model: string, allowedModels: string[], extra: Record<string, unknown> = {}) {
    const now = Date.now();
    return {
      principal: {
        type: 'virtual_key' as const,
        orgId: ORG_ID,
        keyId: VK_ID,
        keyPolicy: {
          allowedModels,
          rpmLimit: 60,
          tpmLimit: 100_000,
          concurrentStreamLimit: 4,
          exactCacheEnabled: false,
          semanticCacheEnabled: false,
          piiRedactionEnabled: false,
          storePayloads: false,
        },
      },
      rawBody: {
        model,
        messages: [{ role: 'user', content: 'Hello provider routing' }],
        ...extra,
      },
      rawBodyBytes: 128,
      leaseTtlMs: 15_000,
      deadlineAt: new Date(now + 15_000),
      hardDeadlineAt: new Date(now + 15_000),
    };
  }

  it('resolves provider before admission and drives pricing, reservation, attempt, breaker, concurrency, dispatch, and settlement', async () => {
    const attempts: RecordedPgAttempt[] = [];
    const pool = createFakePool(attempts);
    const { redis, evalCalls } = createFakeRedis();

    const geminiSource = makeProviderTransport('gemini', GEMINI_FLASH_LITE_MODEL.modelId, 123n);
    const openAiSource = makeProviderTransport('openai', OPENAI_CHAT_MODEL.modelId, 999n);
    const runtimeSource = createRuntimeResponseSource({
      sources: { gemini: geminiSource, openai: openAiSource },
    });

    const spy = createDispatchSpy({
      async dispatch(request) {
        const body = await runtimeSource(request, false);
        return body.attempt;
      },
    });

    const orchestrator = new AdmissionOrchestrator(pool, redis, spy, {
      gatewayInstanceId: 'gw-1',
      gatewayEpoch: 1n,
      fencing: {
        isFenced: () => false,
        getFencedReason: () => null,
        registerActiveStream: () => () => {},
      },
      enabledProviders: new Set(['openai', 'gemini']),
      concurrencyLimits: { global: 10, org: 5, provider: 3 },
    });

    const result = await orchestrator.admitAndDispatch(
      baseInput(GEMINI_FLASH_LITE_MODEL.modelId, [GEMINI_FLASH_LITE_MODEL.modelId], {
        max_tokens: 100,
        temperature: 0.5,
      }),
    );

    const expectedEstimate =
      calculateTokenCostMicrodollars(27n, GEMINI_FLASH_LITE_MODEL.inputMicrodollarsPerMillion) +
      calculateTokenCostMicrodollars(100n, GEMINI_FLASH_LITE_MODEL.outputMicrodollarsPerMillion);

    expect(reserveBudgetMock).toHaveBeenCalledWith(
      redis,
      expect.objectContaining({ orgId: ORG_ID, billingPeriod: '2026-12' }),
      expect.objectContaining({ estimatedCost: expectedEstimate }),
    );
    expect(attempts).toEqual([
      expect.objectContaining({
        attemptNumber: 1,
        provider: 'gemini',
        model: GEMINI_FLASH_LITE_MODEL.modelId,
        estimatedCostMicrodollars: expectedEstimate.toString(),
      }),
    ]);
    expect(evalCalls.some((c) => c.keys[0] === `provider-circuit:${ORG_ID}:gemini`)).toBe(true);
    expect(evalCalls.some((c) => c.keys.includes('policy:concurrency:provider:gemini'))).toBe(true);
    expect(geminiSource).toHaveBeenCalledTimes(1);
    expect(openAiSource).not.toHaveBeenCalled();
    expect(completeStreamMock).toHaveBeenCalledWith(
      redis,
      expect.anything(),
      expect.objectContaining({
        metadata: expect.objectContaining({
          provider: 'gemini',
          model: GEMINI_FLASH_LITE_MODEL.modelId,
          actualCost: 123n,
        }),
      }),
    );
    expect(result.logicalRequest).toMatchObject({
      finalProvider: 'gemini',
      finalModel: GEMINI_FLASH_LITE_MODEL.modelId,
      attemptCount: 1,
    });
  });

  it('rejects disabled provider or invalid provider capabilities BEFORE financial admission', async () => {
    const attempts: RecordedPgAttempt[] = [];
    const pool = createFakePool(attempts);
    const { redis } = createFakeRedis();
    const spy = createDispatchSpy({ dispatch: vi.fn() });

    const orchestrator = new AdmissionOrchestrator(pool, redis, spy, {
      gatewayInstanceId: 'gw-1',
      gatewayEpoch: 1n,
      fencing: {
        isFenced: () => false,
        getFencedReason: () => null,
        registerActiveStream: () => () => {},
      },
      enabledProviders: new Set(['gemini']),
      concurrencyLimits: { global: 10, org: 5, provider: 3 },
    });

    await expect(
      orchestrator.admitAndDispatch(
        baseInput(OPENAI_CHAT_MODEL.modelId, [OPENAI_CHAT_MODEL.modelId]),
      ),
    ).rejects.toMatchObject({ code: 'MODEL_NOT_SUPPORTED', httpStatus: 400 });

    await expect(
      orchestrator.admitAndDispatch(
        baseInput(GEMINI_FLASH_LITE_MODEL.modelId, [GEMINI_FLASH_LITE_MODEL.modelId], {
          max_tokens: GEMINI_FLASH_LITE_MODEL.maxOutputTokens + 1,
        }),
      ),
    ).rejects.toMatchObject({ code: 'INVALID_REQUEST', httpStatus: 400 });

    expect(reserveBudgetMock).not.toHaveBeenCalled();
    expect(attempts).toHaveLength(0);
    expect(spy.calls).toHaveLength(0);
  });

  it('isolates circuit breaker and concurrency limits per resolved provider', async () => {
    const attempts: RecordedPgAttempt[] = [];
    const pool = createFakePool(attempts);
    const { redis } = createFakeRedis({
      openCircuits: new Set([`provider-circuit:${ORG_ID}:openai`]),
      saturatedConcurrencyKeys: new Set(['policy:concurrency:provider:groq']),
    });
    const geminiSource = makeProviderTransport('gemini', GEMINI_FLASH_LITE_MODEL.modelId, 50n);
    const runtimeSource = createRuntimeResponseSource({ sources: { gemini: geminiSource } });
    const spy = createDispatchSpy({
      async dispatch(request) {
        return (await runtimeSource(request, false)).attempt;
      },
    });

    const orchestrator = new AdmissionOrchestrator(pool, redis, spy, {
      gatewayInstanceId: 'gw-1',
      gatewayEpoch: 1n,
      fencing: {
        isFenced: () => false,
        getFencedReason: () => null,
        registerActiveStream: () => () => {},
      },
      enabledProviders: new Set(['openai', 'groq', 'gemini']),
      concurrencyLimits: { global: 10, org: 5, provider: 3 },
    });

    await expect(
      orchestrator.admitAndDispatch(
        baseInput(OPENAI_CHAT_MODEL.modelId, [OPENAI_CHAT_MODEL.modelId]),
      ),
    ).rejects.toMatchObject({ code: 'PROVIDER_CIRCUIT_OPEN', httpStatus: 503 });

    await expect(
      orchestrator.admitAndDispatch(
        baseInput(GROQ_LLAMA_70B_MODEL.modelId, [GROQ_LLAMA_70B_MODEL.modelId]),
      ),
    ).rejects.toMatchObject({ code: 'CONCURRENCY_LIMIT_EXCEEDED', httpStatus: 429 });

    const ok = await orchestrator.admitAndDispatch(
      baseInput(GEMINI_FLASH_LITE_MODEL.modelId, [GEMINI_FLASH_LITE_MODEL.modelId]),
    );
    expect(ok.logicalRequest).toMatchObject({ finalProvider: 'gemini' });
    expect(spy.calls).toHaveLength(1);
  });

  it('gives cross-provider fallback its own reservation, durable attempt, breaker, concurrency lease, and settlement', async () => {
    const attempts: RecordedPgAttempt[] = [];
    const pool = createFakePool(attempts);
    const { redis, evalCalls } = createFakeRedis();

    const geminiSource = makeProviderTransport('gemini', GEMINI_FLASH_LITE_MODEL.modelId, 77n);
    const runtimeSource = createRuntimeResponseSource({ sources: { gemini: geminiSource } });

    const spy = createDispatchSpy({
      async dispatch(request) {
        if (request.provider === 'openai') {
          return {
            outcome: 'pre_token_error',
            httpStatus: 503,
            tokensIn: null,
            tokensOut: null,
            durationMs: 4,
            actualCostMicrodollars: null,
            errorCode: 'UPSTREAM_ERROR',
            retryableUpstream: true,
          };
        }
        return (await runtimeSource(request, false)).attempt;
      },
    });

    const orchestrator = new AdmissionOrchestrator(pool, redis, spy, {
      gatewayInstanceId: 'gw-1',
      gatewayEpoch: 1n,
      fencing: {
        isFenced: () => false,
        getFencedReason: () => null,
        registerActiveStream: () => () => {},
      },
      enabledProviders: new Set(['openai', 'gemini']),
      fallbackModels: {
        [OPENAI_CHAT_MODEL.modelId]: `gemini:${GEMINI_FLASH_LITE_MODEL.modelId}`,
      },
      concurrencyLimits: { global: 10, org: 5, provider: 3 },
    });

    const result = await orchestrator.admitAndDispatch(
      baseInput(
        OPENAI_CHAT_MODEL.modelId,
        [OPENAI_CHAT_MODEL.modelId, GEMINI_FLASH_LITE_MODEL.modelId],
        { max_tokens: 100 },
      ),
    );

    expect(spy.calls).toHaveLength(2);
    expect(reserveBudgetMock).toHaveBeenCalledTimes(2);
    expect(attempts).toHaveLength(2);
    expect(attempts[0]).toMatchObject({
      attemptNumber: 1,
      provider: 'openai',
      model: OPENAI_CHAT_MODEL.modelId,
    });
    expect(attempts[1]).toMatchObject({
      attemptNumber: 2,
      provider: 'gemini',
      model: GEMINI_FLASH_LITE_MODEL.modelId,
    });
    expect(attempts[0]!.attemptId).not.toBe(attempts[1]!.attemptId);
    expect(evalCalls.some((c) => c.keys[0] === `provider-circuit:${ORG_ID}:openai`)).toBe(true);
    expect(evalCalls.some((c) => c.keys[0] === `provider-circuit:${ORG_ID}:gemini`)).toBe(true);
    expect(evalCalls.some((c) => c.keys.includes('policy:concurrency:provider:openai'))).toBe(true);
    expect(evalCalls.some((c) => c.keys.includes('policy:concurrency:provider:gemini'))).toBe(true);
    expect(completeStreamMock).toHaveBeenCalledTimes(2);
    expect(result.logicalRequest).toMatchObject({
      status: 'completed',
      finalProvider: 'gemini',
      finalModel: GEMINI_FLASH_LITE_MODEL.modelId,
      attemptCount: 2,
    });
  });
});
