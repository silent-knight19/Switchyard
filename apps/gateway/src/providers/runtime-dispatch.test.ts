import { describe, expect, it, vi } from 'vitest';
import {
  GEMINI_FLASH_LITE_MODEL,
  GROQ_LLAMA_70B_MODEL,
  OPENAI_CHAT_MODEL,
} from '@switchyard/shared';
import { PolicyError } from '../policies/ip-throttle.js';
import type { OpenSyntheticResponse } from '../proxy/chat-transport.js';
import { createRuntimeResponseSource } from './runtime-dispatch.js';

function makeSource(text: string): OpenSyntheticResponse {
  return vi.fn(async () => ({
    contentType: 'application/json',
    bytes: (async function* () {
      yield new TextEncoder().encode(JSON.stringify({ kind: 'completed', text }));
    })(),
    attempt: {
      provider: 'mock',
      model: 'mock',
      outcome: 'completed' as const,
      httpStatus: 200,
      tokensIn: 1,
      tokensOut: 1,
      durationMs: 1,
    },
  })) as unknown as OpenSyntheticResponse;
}

describe('F-04: Runtime provider selection and dispatch', () => {
  it('routes Gemini, Groq, and OpenAI models to their respective provider sources', async () => {
    const gemini = makeSource('from-gemini');
    const groq = makeSource('from-groq');
    const openai = makeSource('from-openai');

    const dispatch = createRuntimeResponseSource({
      sources: { gemini, groq, openai },
    });

    await dispatch(
      { model: GEMINI_FLASH_LITE_MODEL.modelId, orgId: 'org-1', requestId: 'r1' } as never,
      false,
    );
    expect(gemini).toHaveBeenCalledTimes(1);

    await dispatch(
      { model: GROQ_LLAMA_70B_MODEL.modelId, orgId: 'org-1', requestId: 'r2' } as never,
      false,
    );
    expect(groq).toHaveBeenCalledTimes(1);

    await dispatch(
      { model: OPENAI_CHAT_MODEL.modelId, orgId: 'org-1', requestId: 'r3' } as never,
      false,
    );
    expect(openai).toHaveBeenCalledTimes(1);
  });

  it('falls back to fallbackSource on retryable PolicyError and rejects unsupported models without fallback', async () => {
    const gemini = vi.fn(async () => {
      throw new PolicyError({
        code: 'UPSTREAM_UNAVAILABLE',
        message: 'temporary',
        httpStatus: 503,
        retryable: true,
      });
    });
    const fallbackSource = makeSource('from-fallback');

    const withFallback = createRuntimeResponseSource({
      sources: { gemini },
      fallbackSource,
    });

    await withFallback(
      { model: GEMINI_FLASH_LITE_MODEL.modelId, orgId: 'org-1', requestId: 'r4' } as never,
      false,
    );
    expect(fallbackSource).toHaveBeenCalledTimes(1);

    const withoutFallback = createRuntimeResponseSource({ sources: {} });
    await expect(
      withoutFallback(
        { model: 'unknown-model', orgId: 'org-1', requestId: 'r5' } as never,
        false,
      ),
    ).rejects.toMatchObject({ code: 'INVALID_REQUEST', httpStatus: 400 });
  });
});
