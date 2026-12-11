import { GROQ_LLAMA_70B_MODEL } from '@switchyard/shared';
import type { OpenSyntheticResponse } from '../proxy/chat-transport.js';
import { PolicyError } from '../policies/ip-throttle.js';
import type { ValidatedDispatchRequest } from '../policies/request-validation.js';
import { normalizeChatCompletionResponse } from './chat-completion-response.js';
import { createGroqTransport, upstreamLimits } from './https-transport.js';

const PRICE_VALIDITY_MS = 30 * 86_400_000;

export function validateGroqChat(payload: ValidatedDispatchRequest, now = Date.now()): void {
  const age = now - Date.parse(GROQ_LLAMA_70B_MODEL.lastVerified);
  if (age < 0 || age >= PRICE_VALIDITY_MS) {
    throw new PolicyError({
      code: 'UPSTREAM_UNAVAILABLE',
      message: 'Provider pricing needs verification',
      httpStatus: 503,
      retryable: true,
    });
  }
  if (
    payload.model !== GROQ_LLAMA_70B_MODEL.modelId ||
    payload.messages.some(({ role }) => role === 'tool') ||
    (payload.temperature !== undefined && (payload.temperature < 0 || payload.temperature > 2)) ||
    (payload.max_tokens ?? 0) > GROQ_LLAMA_70B_MODEL.maxOutputTokens
  ) {
    throw new PolicyError({
      code: 'INVALID_REQUEST',
      message: 'Unsupported model or parameter',
      httpStatus: 400,
      retryable: false,
    });
  }
}

export function groqResponseSource(
  loadSecret: (orgId: string) => Promise<Buffer>,
  connect = createGroqTransport(new Set([GROQ_LLAMA_70B_MODEL.modelId])),
): OpenSyntheticResponse {
  return async ({ payload, orgId, signal: parent }, stream) => {
    if (!payload) throw new Error('Missing prepared payload');
    validateGroqChat(payload);
    const signal = parent ?? AbortSignal.timeout(upstreamLimits.totalMs);
    const start = performance.now();
    const secret = await loadSecret(orgId);
    try {
      const result = await connect(
        {
          model: GROQ_LLAMA_70B_MODEL.modelId,
          messages: payload.messages,
          stream,
          max_completion_tokens: payload.max_tokens ?? 4096,
          ...(payload.temperature !== undefined ? { temperature: payload.temperature } : {}),
          ...(stream ? { stream_options: { include_usage: true } } : {}),
        },
        secret.toString('utf8'),
        signal,
      );
      return normalizeChatCompletionResponse(result, stream, signal, GROQ_LLAMA_70B_MODEL, start);
    } finally {
      secret.fill(0);
    }
  };
}
