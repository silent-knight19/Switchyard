import { describe, expect, it, vi } from 'vitest';
import {
  GEMINI_FLASH_LITE_MODEL,
  GROQ_LLAMA_70B_MODEL,
  MOCK_DETERMINISTIC_MODEL,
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

describe('P5-F08: Runtime provider selection and dispatch', () => {
  it('routes Mock, Gemini, Groq, and OpenAI models to their respective provider sources', async () => {
    const mock = makeSource('from-mock');
    const gemini = makeSource('from-gemini');
    const groq = makeSource('from-groq');
    const openai = makeSource('from-openai');

    const dispatch = createRuntimeResponseSource({
      sources: { mock, gemini, groq, openai },
    });

    await dispatch(
      { model: MOCK_DETERMINISTIC_MODEL.modelId, orgId: 'org-1', requestId: 'r0' } as never,
      false,
    );
    expect(mock).toHaveBeenCalledTimes(1);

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
      { model: `openai:${OPENAI_CHAT_MODEL.modelId}`, orgId: 'org-1', requestId: 'r3' } as never,
      false,
    );
    expect(openai).toHaveBeenCalledTimes(1);
    expect(openai).toHaveBeenCalledWith(
      expect.objectContaining({ provider: 'openai', model: OPENAI_CHAT_MODEL.modelId }),
      false,
    );
  });

  it('never performs adapter-level fallback and rejects unconfigured/mismatched/unknown models', async () => {
    const gemini = vi.fn(async () => {
      throw new PolicyError({
        code: 'UPSTREAM_UNAVAILABLE',
        message: 'temporary',
        httpStatus: 503,
        retryable: true,
      });
    });
    const mock = makeSource('from-mock');

    const dispatch = createRuntimeResponseSource({
      sources: { gemini, mock },
    });

    await expect(
      dispatch(
        { model: GEMINI_FLASH_LITE_MODEL.modelId, orgId: 'org-1', requestId: 'r4' } as never,
        false,
      ),
    ).rejects.toMatchObject({ code: 'UPSTREAM_UNAVAILABLE', httpStatus: 503 });
    expect(mock).not.toHaveBeenCalled();

    await expect(
      dispatch(
        {
          provider: 'openai',
          model: GEMINI_FLASH_LITE_MODEL.modelId,
          orgId: 'org-1',
          requestId: 'r4b',
        } as never,
        false,
      ),
    ).rejects.toMatchObject({ code: 'INVALID_REQUEST', httpStatus: 400 });

    const unconfigured = createRuntimeResponseSource({ sources: {} });
    await expect(
      unconfigured(
        { model: OPENAI_CHAT_MODEL.modelId, orgId: 'org-1', requestId: 'r5' } as never,
        false,
      ),
    ).rejects.toMatchObject({ code: 'PROVIDER_UNAVAILABLE', httpStatus: 503 });

    await expect(
      unconfigured({ model: 'unknown-model', orgId: 'org-1', requestId: 'r6' } as never, false),
    ).rejects.toMatchObject({ code: 'INVALID_REQUEST', httpStatus: 400 });
  });
});
