import { GatewayError, resolveModelPricing, type ModelPricingEntry } from '@switchyard/shared';
import { PolicyError } from '../policies/ip-throttle.js';
import type { ValidatedDispatchRequest } from '../policies/request-validation.js';
import { validateGeminiChat } from './gemini-chat.js';
import { validateGroqChat } from './groq-chat.js';
import { validateOpenAiChat } from './openai-chat.js';

export type RegisteredProviderId = 'mock' | 'openai' | 'gemini' | 'groq';

export interface ResolveProviderOptions {
  readonly preferredProvider?: string;
  readonly enabledProviders?: ReadonlySet<string>;
}

const OPENAI_CONTEXT_LIMIT = 272_000;

export function resolveProviderAndModel(
  requestedModel: string,
  options: ResolveProviderOptions = {},
): ModelPricingEntry {
  let pricing: ModelPricingEntry;
  try {
    pricing = resolveModelPricing(requestedModel, options.preferredProvider);
  } catch (err) {
    if (err instanceof GatewayError) {
      throw new PolicyError({
        code: err.code,
        message: err.message,
        httpStatus: err.httpStatus,
        retryable: false,
        ...(err.details ? { details: err.details } : {}),
      });
    }
    throw err;
  }

  if (options.enabledProviders && !options.enabledProviders.has(pricing.provider)) {
    throw new PolicyError({
      code: 'MODEL_NOT_SUPPORTED',
      message: `Provider '${pricing.provider}' is not enabled`,
      httpStatus: 400,
      retryable: false,
      details: { provider: pricing.provider, modelId: pricing.modelId },
    });
  }

  return pricing;
}

export function validateProviderCapabilities(
  pricing: ModelPricingEntry,
  payload: ValidatedDispatchRequest,
  inputTokens: number,
  outputTokens: number,
): void {
  if (outputTokens > pricing.maxOutputTokens || (payload.stream && !pricing.supportsStreaming)) {
    throw new PolicyError({
      code: 'INVALID_REQUEST',
      message: 'Model capability exceeded',
      httpStatus: 400,
      retryable: false,
    });
  }

  const normalized =
    payload.model === pricing.modelId ? payload : { ...payload, model: pricing.modelId };

  switch (pricing.provider) {
    case 'openai': {
      validateOpenAiChat(normalized);
      if (inputTokens + outputTokens > OPENAI_CONTEXT_LIMIT) {
        throw new PolicyError({
          code: 'INVALID_REQUEST',
          message: 'Request exceeds the supported provider token budget',
          httpStatus: 400,
          retryable: false,
        });
      }
      return;
    }
    case 'gemini':
      validateGeminiChat(normalized);
      return;
    case 'groq':
      validateGroqChat(normalized);
      return;
    case 'mock':
      return;
    default:
      throw new PolicyError({
        code: 'MODEL_NOT_SUPPORTED',
        message: `Unsupported provider '${pricing.provider}'`,
        httpStatus: 400,
        retryable: false,
      });
  }
}
