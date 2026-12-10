import { MOCK_DETERMINISTIC_MODEL, MOCK_FALLBACK_MODEL } from '@switchyard/shared';
import type { OpenSyntheticResponse } from '../proxy/chat-transport.js';
import { UpstreamTransportError, parseRetryAfter } from './https-transport.js';
import { normalizeChatCompletionResponse } from './chat-completion-response.js';

/** Private mock only. The operator selects a port. Host, path and headers are fixed. */
export function loopbackMockResponseSource(port: number): OpenSyntheticResponse {
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new RangeError('Invalid mock upstream port');
  }
  const endpoint = `http://127.0.0.1:${port}/v1/chat/completions`;
  return async (dispatch, stream) => {
    const pricing = [MOCK_DETERMINISTIC_MODEL, MOCK_FALLBACK_MODEL].find(
      ({ modelId }) => modelId === dispatch.model,
    );
    if (!dispatch.payload || !pricing) {
      throw new Error('Invalid mock dispatch');
    }
    const start = performance.now();
    const signal = dispatch.signal ?? AbortSignal.timeout(15_000);
    const response = await fetch(endpoint, {
      method: 'POST',
      signal,
      redirect: 'error',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        model: 'mock-chat-v1',
        messages: dispatch.payload.messages,
        stream,
        ...(stream ? { stream_options: { include_usage: true } } : {}),
      }),
    });
    if (response.status !== 200 || !response.body) {
      await response.body?.cancel();
      throw new UpstreamTransportError(
        'UPSTREAM_REJECTED',
        response.status,
        parseRetryAfter(response.headers.get('retry-after')),
      );
    }

    return normalizeChatCompletionResponse(
      { contentType: response.headers.get('content-type') ?? '', bytes: response.body },
      stream,
      signal,
      pricing,
      start,
    );
  };
}
