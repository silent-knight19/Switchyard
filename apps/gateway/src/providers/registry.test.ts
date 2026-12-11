import { describe, expect, it } from 'vitest';
import {
  GEMINI_FLASH_LITE_MODEL,
  GROQ_LLAMA_70B_MODEL,
  MOCK_DETERMINISTIC_MODEL,
  OPENAI_CHAT_MODEL,
} from '@switchyard/shared';
import { resolveProviderAndModel, validateProviderCapabilities } from './registry.js';

describe('P5-F08: Provider registry and capability validation', () => {
  it('resolves provider and model before admission and enforces enabledProviders', () => {
    expect(resolveProviderAndModel(MOCK_DETERMINISTIC_MODEL.modelId)).toEqual(
      MOCK_DETERMINISTIC_MODEL,
    );
    expect(resolveProviderAndModel(`openai:${OPENAI_CHAT_MODEL.modelId}`)).toEqual(
      OPENAI_CHAT_MODEL,
    );
    expect(resolveProviderAndModel(GEMINI_FLASH_LITE_MODEL.modelId)).toEqual(
      GEMINI_FLASH_LITE_MODEL,
    );
    expect(resolveProviderAndModel(GROQ_LLAMA_70B_MODEL.modelId)).toEqual(GROQ_LLAMA_70B_MODEL);

    expect(() =>
      resolveProviderAndModel(OPENAI_CHAT_MODEL.modelId, {
        enabledProviders: new Set(['mock', 'gemini']),
      }),
    ).toThrowError(expect.objectContaining({ code: 'MODEL_NOT_SUPPORTED', httpStatus: 400 }));

    expect(() => resolveProviderAndModel('unknown-model')).toThrowError(
      expect.objectContaining({ code: 'MODEL_UNPRICED', httpStatus: 400 }),
    );
  });

  it('enforces provider-specific capabilities for OpenAI, Gemini, Groq, and Mock', () => {
    expect(() =>
      validateProviderCapabilities(
        OPENAI_CHAT_MODEL,
        {
          model: `openai:${OPENAI_CHAT_MODEL.modelId}`,
          messages: [{ role: 'user', content: 'hi' }],
          temperature: 0,
        },
        20,
        256,
      ),
    ).toThrowError(expect.objectContaining({ code: 'INVALID_REQUEST', httpStatus: 400 }));

    expect(() =>
      validateProviderCapabilities(
        OPENAI_CHAT_MODEL,
        {
          model: OPENAI_CHAT_MODEL.modelId,
          messages: [{ role: 'user', content: 'hi' }],
          temperature: 1,
        },
        270_000,
        4096,
      ),
    ).toThrowError(expect.objectContaining({ code: 'INVALID_REQUEST', httpStatus: 400 }));

    expect(() =>
      validateProviderCapabilities(
        GEMINI_FLASH_LITE_MODEL,
        {
          model: GEMINI_FLASH_LITE_MODEL.modelId,
          messages: [{ role: 'user', content: 'hi' }],
          temperature: 0.7,
        },
        20,
        256,
      ),
    ).not.toThrow();

    expect(() =>
      validateProviderCapabilities(
        GROQ_LLAMA_70B_MODEL,
        {
          model: GROQ_LLAMA_70B_MODEL.modelId,
          messages: [{ role: 'user', content: 'hi' }],
          max_tokens: GROQ_LLAMA_70B_MODEL.maxOutputTokens + 1,
        },
        20,
        GROQ_LLAMA_70B_MODEL.maxOutputTokens + 1,
      ),
    ).toThrowError(expect.objectContaining({ code: 'INVALID_REQUEST', httpStatus: 400 }));
  });
});
