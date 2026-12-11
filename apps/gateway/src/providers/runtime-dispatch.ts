import type pg from 'pg';
import {
  GEMINI_FLASH_LITE_MODEL,
  GROQ_LLAMA_70B_MODEL,
  OPENAI_CHAT_MODEL,
} from '@switchyard/shared';
import type { OpenSyntheticResponse } from '../proxy/chat-transport.js';
import { PolicyError } from '../policies/ip-throttle.js';
import type { EnvelopeVault } from '../vault/envelope.js';
import { geminiResponseSource } from './gemini-chat.js';
import { groqResponseSource } from './groq-chat.js';
import { openAiResponseSource } from './openai-chat.js';
import { createProviderCredentialLoader } from './openai-credential.js';

export interface RuntimeDispatchOptions {
  pool?: pg.Pool;
  vault?: EnvelopeVault;
  openAiEnabled?: boolean;
  geminiEnabled?: boolean;
  groqEnabled?: boolean;
  fallbackSource?: OpenSyntheticResponse;
  sources?: Partial<Record<'openai' | 'gemini' | 'groq', OpenSyntheticResponse>>;
}

export function createRuntimeResponseSource(
  options: RuntimeDispatchOptions,
): OpenSyntheticResponse {
  const { pool, vault, fallbackSource, sources = {} } = options;

  const openAiSource =
    sources.openai ??
    (options.openAiEnabled && pool && vault
      ? openAiResponseSource(createProviderCredentialLoader(pool, vault, 'openai'))
      : undefined);

  const geminiSource =
    sources.gemini ??
    (options.geminiEnabled && pool && vault
      ? geminiResponseSource(createProviderCredentialLoader(pool, vault, 'gemini'))
      : undefined);

  const groqSource =
    sources.groq ??
    (options.groqEnabled && pool && vault
      ? groqResponseSource(createProviderCredentialLoader(pool, vault, 'groq'))
      : undefined);

  return async (request, stream) => {
    const model = request.payload?.model ?? request.model;
    let primary: OpenSyntheticResponse | undefined;

    if (model === GEMINI_FLASH_LITE_MODEL.modelId) {
      primary = geminiSource;
    } else if (model === GROQ_LLAMA_70B_MODEL.modelId) {
      primary = groqSource;
    } else if (model === OPENAI_CHAT_MODEL.modelId) {
      primary = openAiSource;
    }

    if (primary) {
      try {
        return await primary(request, stream);
      } catch (err) {
        if (fallbackSource && err instanceof PolicyError && err.retryable) {
          return fallbackSource(request, stream);
        }
        throw err;
      }
    }

    if (fallbackSource) {
      return fallbackSource(request, stream);
    }

    throw new PolicyError({
      code: 'INVALID_REQUEST',
      message: 'Unsupported model or parameter',
      httpStatus: 400,
      retryable: false,
    });
  };
}
