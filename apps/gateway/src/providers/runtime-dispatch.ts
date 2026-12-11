import type pg from 'pg';
import { GatewayError, resolveModelPricing, type ModelPricingEntry } from '@switchyard/shared';
import type { OpenSyntheticResponse } from '../proxy/chat-transport.js';
import { PolicyError } from '../policies/ip-throttle.js';
import type { EnvelopeVault } from '../vault/envelope.js';
import { geminiResponseSource } from './gemini-chat.js';
import { groqResponseSource } from './groq-chat.js';
import { openAiResponseSource } from './openai-chat.js';
import { createProviderCredentialLoader } from './openai-credential.js';

export type RuntimeProviderId = 'mock' | 'openai' | 'gemini' | 'groq';

export interface RuntimeDispatchOptions {
  pool?: pg.Pool;
  vault?: EnvelopeVault;
  openAiEnabled?: boolean;
  geminiEnabled?: boolean;
  groqEnabled?: boolean;
  sources?: Partial<Record<RuntimeProviderId, OpenSyntheticResponse>>;
}

export function createRuntimeResponseSource(
  options: RuntimeDispatchOptions,
): OpenSyntheticResponse {
  const { pool, vault, sources = {} } = options;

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

  const resolvedSources: Partial<Record<RuntimeProviderId, OpenSyntheticResponse>> = {
    ...(sources.mock ? { mock: sources.mock } : {}),
    ...(openAiSource ? { openai: openAiSource } : {}),
    ...(geminiSource ? { gemini: geminiSource } : {}),
    ...(groqSource ? { groq: groqSource } : {}),
  };

  return async (request, stream) => {
    const requestedModel = request.payload?.model ?? request.model;
    let pricing: ModelPricingEntry;
    try {
      pricing = resolveModelPricing(requestedModel, request.provider || undefined);
    } catch (err) {
      if (err instanceof GatewayError) {
        throw new PolicyError({
          code: 'INVALID_REQUEST',
          message: 'Unsupported model or parameter',
          httpStatus: 400,
          retryable: false,
        });
      }
      throw err;
    }

    if (request.provider && request.provider !== pricing.provider) {
      throw new PolicyError({
        code: 'INVALID_REQUEST',
        message: 'Provider does not match requested model',
        httpStatus: 400,
        retryable: false,
      });
    }

    const source = resolvedSources[pricing.provider as RuntimeProviderId];
    if (!source) {
      throw new PolicyError({
        code: 'PROVIDER_UNAVAILABLE',
        message: `Provider '${pricing.provider}' is not enabled`,
        httpStatus: 503,
        retryable: false,
      });
    }

    return source(
      {
        ...request,
        provider: pricing.provider,
        model: pricing.modelId,
        ...(request.payload ? { payload: { ...request.payload, model: pricing.modelId } } : {}),
      },
      stream,
    );
  };
}
