import { GatewayError } from './domain.js';
import type { Microdollars } from './money.js';

export const PRICING_TABLE_VERSION = '2026-04-01';

export interface ModelPricingEntry {
  provider: string;
  modelId: string;
  inputMicrodollarsPerMillion: Microdollars;
  outputMicrodollarsPerMillion: Microdollars;
  currency: 'USD';
  effectiveDate: string;
  pricingSourceUrl: string;
  lastVerified: string;
  maxOutputTokens: number;
  supportsReasoning: boolean;
  supportsStreaming: boolean;
  fallbackModelId?: string;
}

export const MOCK_DETERMINISTIC_MODEL: ModelPricingEntry = {
  provider: 'mock',
  modelId: 'mock-deterministic-v1',
  inputMicrodollarsPerMillion: 100_000n,
  outputMicrodollarsPerMillion: 200_000n,
  currency: 'USD',
  effectiveDate: '2026-04-01',
  pricingSourceUrl: 'internal://switchyard/mock-deterministic-v1',
  lastVerified: '2026-04-01',
  maxOutputTokens: 4096,
  supportsReasoning: false,
  supportsStreaming: true,
};

export const MOCK_FALLBACK_MODEL: ModelPricingEntry = {
  ...MOCK_DETERMINISTIC_MODEL,
  modelId: 'mock-deterministic-fallback-v1',
};

export const OPENAI_CHAT_MODEL: ModelPricingEntry = {
  provider: 'openai',
  modelId: 'gpt-5.4-mini-2026-03-17',
  inputMicrodollarsPerMillion: 750_000n,
  outputMicrodollarsPerMillion: 4_500_000n,
  currency: 'USD',
  effectiveDate: '2026-12-10',
  pricingSourceUrl: 'https://developers.openai.com/api/docs/models/gpt-5.4-mini',
  lastVerified: '2026-12-10',
  maxOutputTokens: 128_000,
  supportsReasoning: true,
  supportsStreaming: true,
};

export const GEMINI_FLASH_LITE_MODEL: ModelPricingEntry = {
  provider: 'gemini',
  modelId: 'gemini-2.5-flash-lite',
  inputMicrodollarsPerMillion: 100_000n,
  outputMicrodollarsPerMillion: 400_000n,
  currency: 'USD',
  effectiveDate: '2026-12-10',
  pricingSourceUrl: 'https://ai.google.dev/gemini-api/docs/pricing',
  lastVerified: '2026-12-10',
  maxOutputTokens: 65_536,
  supportsReasoning: true,
  supportsStreaming: true,
};

export const GROQ_LLAMA_70B_MODEL: ModelPricingEntry = {
  provider: 'groq',
  modelId: 'llama-3.3-70b-versatile',
  inputMicrodollarsPerMillion: 590_000n,
  outputMicrodollarsPerMillion: 790_000n,
  currency: 'USD',
  effectiveDate: '2026-12-10',
  pricingSourceUrl: 'https://console.groq.com/docs/models',
  lastVerified: '2026-12-10',
  maxOutputTokens: 32_768,
  supportsReasoning: false,
  supportsStreaming: true,
};

const PRICING_ENTRIES: readonly ModelPricingEntry[] = [
  MOCK_DETERMINISTIC_MODEL,
  MOCK_FALLBACK_MODEL,
  OPENAI_CHAT_MODEL,
  GEMINI_FLASH_LITE_MODEL,
  GROQ_LLAMA_70B_MODEL,
];

const PRICING_INDEX = new Map<string, ModelPricingEntry>(
  PRICING_ENTRIES.map((entry) => [`${entry.provider}:${entry.modelId}`, entry]),
);

const MODEL_ID_INDEX = new Map<string, ModelPricingEntry[]>();
for (const entry of PRICING_ENTRIES) {
  const list = MODEL_ID_INDEX.get(entry.modelId);
  if (list) {
    list.push(entry);
  } else {
    MODEL_ID_INDEX.set(entry.modelId, [entry]);
  }
}

export function hasModelPricing(provider: string, modelId: string): boolean {
  return PRICING_INDEX.has(`${provider}:${modelId}`);
}

export function getModelPricing(provider: string, modelId: string): ModelPricingEntry {
  const entry = PRICING_INDEX.get(`${provider}:${modelId}`);
  if (!entry) {
    throw new GatewayError({
      code: 'MODEL_UNPRICED',
      message: `Model '${provider}:${modelId}' is unknown or unpriced.`,
      httpStatus: 400,
      retryable: false,
      details: { provider, modelId },
    });
  }
  return entry;
}

export function resolveModelPricing(
  requestedModel: string,
  preferredProvider?: string,
): ModelPricingEntry {
  const colonIdx = requestedModel.indexOf(':');
  if (colonIdx !== -1) {
    const provider = requestedModel.slice(0, colonIdx);
    const modelId = requestedModel.slice(colonIdx + 1);
    if (!provider || !modelId) {
      throw new GatewayError({
        code: 'MODEL_UNPRICED',
        message: `Model '${requestedModel}' is unknown or unpriced.`,
        httpStatus: 400,
        retryable: false,
        details: { modelId: requestedModel },
      });
    }
    return getModelPricing(provider, modelId);
  }

  if (preferredProvider) {
    const preferred = PRICING_INDEX.get(`${preferredProvider}:${requestedModel}`);
    if (preferred) {
      return preferred;
    }
  }

  const matches = MODEL_ID_INDEX.get(requestedModel);
  if (matches && matches.length === 1) {
    return matches[0]!;
  }

  throw new GatewayError({
    code: 'MODEL_UNPRICED',
    message: `Model '${requestedModel}' is unknown or unpriced.`,
    httpStatus: 400,
    retryable: false,
    details: { modelId: requestedModel },
  });
}

export function listModelPricing(): readonly ModelPricingEntry[] {
  return PRICING_ENTRIES;
}
