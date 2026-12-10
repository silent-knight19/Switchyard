import { OPENAI_CHAT_MODEL } from '@switchyard/shared';
import type { OpenSyntheticResponse } from '../proxy/chat-transport.js';
import { PolicyError } from '../policies/ip-throttle.js';
import type { ValidatedDispatchRequest } from '../policies/request-validation.js';
import { normalizeChatCompletionResponse } from './chat-completion-response.js';
import { createOpenAiTransport, upstreamLimits } from './https-transport.js';

const CACHE_INPUT_MICRODOLLARS = 75_000n;
const PRICE_VALIDITY_MS = 30 * 86_400_000;

export function validateOpenAiChat(payload: ValidatedDispatchRequest, now = Date.now()): void {
  const age = now - Date.parse(OPENAI_CHAT_MODEL.lastVerified);
  if (age < 0 || age >= PRICE_VALIDITY_MS) {
    throw new PolicyError({
      code: 'UPSTREAM_UNAVAILABLE',
      message: 'Provider pricing needs verification',
      httpStatus: 503,
      retryable: true,
    });
  }
  if (
    payload.model !== OPENAI_CHAT_MODEL.modelId ||
    payload.messages.some(({ role }) => role === 'tool') ||
    (payload.temperature !== undefined && payload.temperature !== 1) ||
    (payload.max_tokens ?? 0) > OPENAI_CHAT_MODEL.maxOutputTokens
  ) {
    throw new PolicyError({
      code: 'INVALID_REQUEST',
      message: 'Unsupported model or parameter',
      httpStatus: 400,
      retryable: false,
    });
  }
}

export function openAiResponseSource(
  loadSecret: (orgId: string) => Promise<Buffer>,
  connect = createOpenAiTransport(new Set([OPENAI_CHAT_MODEL.modelId])),
): OpenSyntheticResponse {
  return async ({ payload, orgId, signal: parent }, stream) => {
    if (!payload) throw new Error('Missing prepared payload');
    validateOpenAiChat(payload);
    const signal = parent ?? AbortSignal.timeout(upstreamLimits.totalMs);
    const start = performance.now();
    const secret = await loadSecret(orgId);
    try {
      const result = await connect(
        {
          model: OPENAI_CHAT_MODEL.modelId,
          messages: payload.messages,
          stream,
          max_completion_tokens: payload.max_tokens ?? 4096,
          reasoning_effort: 'none',
          store: false,
          ...(stream ? { stream_options: { include_usage: true } } : {}),
        },
        secret.toString('utf8'),
        signal,
      );
      return normalizeChatCompletionResponse(
        result,
        stream,
        signal,
        OPENAI_CHAT_MODEL,
        start,
        CACHE_INPUT_MICRODOLLARS,
      );
    } finally {
      secret.fill(0);
    }
  };
}
