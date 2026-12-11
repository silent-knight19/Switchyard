import { describe, expect, it, vi } from 'vitest';
import { GEMINI_FLASH_LITE_MODEL } from '@switchyard/shared';
import { geminiResponseSource, validateGeminiChat } from './gemini-chat.js';
import { UpstreamTransportError } from './https-transport.js';
import { forwardProviderStream, readProviderJson } from '../proxy/response-transport.js';

const payload = {
  model: GEMINI_FLASH_LITE_MODEL.modelId,
  messages: [
    { role: 'system' as const, content: 'Be concise.' },
    { role: 'user' as const, content: 'Synthetic fixture' },
  ],
  max_tokens: 20,
  temperature: 0.7,
};
const signal = new AbortController().signal;
const request = {
  requestId: 'request',
  attemptId: 'attempt',
  orgId: 'org',
  provider: 'gemini',
  model: payload.model,
  hardDeadlineAt: new Date(),
  payload,
  signal,
};

function wire(contentType: string, data: string) {
  return {
    contentType,
    bytes: (async function* () {
      yield new TextEncoder().encode(data);
    })(),
  };
}

describe('Gemini chat adapter', () => {
  it('rejects stale prices, unknown models, and capability mismatches', () => {
    const verified = Date.parse(GEMINI_FLASH_LITE_MODEL.lastVerified);
    expect(() => validateGeminiChat(payload, verified)).not.toThrow();
    expect(() => validateGeminiChat(payload, verified + 31 * 86_400_000)).toThrow('pricing');
    expect(() => validateGeminiChat({ ...payload, temperature: -0.1 }, verified)).toThrow(
      'Unsupported',
    );
    expect(() => validateGeminiChat({ ...payload, model: 'unknown' }, verified)).toThrow(
      'Unsupported',
    );
    expect(() =>
      validateGeminiChat(
        { ...payload, max_tokens: GEMINI_FLASH_LITE_MODEL.maxOutputTokens + 1 },
        verified,
      ),
    ).toThrow('Unsupported');
    expect(() =>
      validateGeminiChat(
        { ...payload, messages: [{ role: 'tool', content: 'x' }] } as unknown as typeof payload,
        verified,
      ),
    ).toThrow('Unsupported');
  });

  it('maps JSON parameters including systemInstruction and reasoning tokens', async () => {
    const secret = Buffer.from('synthetic-gemini-key');
    const connect = vi.fn(async () =>
      wire(
        'application/json',
        JSON.stringify({
          candidates: [{ content: { parts: [{ text: 'gemini-reply' }] } }],
          usageMetadata: {
            promptTokenCount: 1_000,
            candidatesTokenCount: 400,
            thoughtsTokenCount: 100,
          },
        }),
      ),
    );
    const source = await geminiResponseSource(async () => secret, connect)(request, false);
    expect(connect).toHaveBeenCalledExactlyOnceWith(
      {
        model: payload.model,
        stream: false,
        contents: [{ role: 'user', parts: [{ text: 'Synthetic fixture' }] }],
        systemInstruction: { parts: [{ text: 'Be concise.' }] },
        generationConfig: { maxOutputTokens: 20, temperature: 0.7 },
      },
      'synthetic-gemini-key',
      signal,
    );
    expect(secret.every((byte) => byte === 0)).toBe(true);
    expect(await readProviderJson(source, signal)).toEqual({
      kind: 'completed',
      text: 'gemini-reply',
      usage: { inputTokens: 1_000, outputTokens: 500 },
    });
    expect(source.attempt.actualCostMicrodollars).toBe(300n);
  });

  it.each([false, true])(
    'handles SSE completion and usage-only final event (%s)',
    async (withUsage) => {
      const frames =
        'data: {"candidates":[{"content":{"parts":[{"text":"hello"}]}}]}\n\n' +
        (withUsage
          ? 'data: {"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":5}}\n\n'
          : '') +
        'data: [DONE]\n\n';
      const connect = vi.fn(async () => wire('text/event-stream', frames));
      const source = await geminiResponseSource(async () => Buffer.from('fixture'), connect)(
        request,
        true,
      );
      const events: unknown[] = [];
      expect(
        await forwardProviderStream(source, signal, async (event) => {
          events.push(event);
        }),
      ).toBe(true);
      expect(events).toEqual([
        { kind: 'content', text: 'hello' },
        ...(withUsage ? [{ kind: 'usage', usage: { inputTokens: 10, outputTokens: 5 } }] : []),
      ]);
      expect(source.attempt.actualCostMicrodollars).toBe(withUsage ? 3n : null);
    },
  );

  it('rejects malformed SSE events and missing JSON usage', async () => {
    const badSse = vi.fn(async () => wire('text/event-stream', 'data: {not-json\n\n'));
    const sseSource = await geminiResponseSource(async () => Buffer.from('fixture'), badSse)(
      request,
      true,
    );
    await expect(forwardProviderStream(sseSource, signal, async () => {})).rejects.toThrow();

    const missingUsage = vi.fn(async () =>
      wire(
        'application/json',
        JSON.stringify({ candidates: [{ content: { parts: [{ text: 'hi' }] } }] }),
      ),
    );
    const jsonSource = await geminiResponseSource(async () => Buffer.from('fixture'), missingUsage)(
      request,
      false,
    );
    await expect(readProviderJson(jsonSource, signal)).rejects.toThrow('Missing provider usage');
  });

  it('propagates auth failure, rate limiting, 5xx, timeout, and cancellation', async () => {
    for (const [status, retryAfter] of [
      [401, undefined],
      [429, 5000],
      [503, undefined],
    ] as const) {
      const connect = vi.fn(async () => {
        throw new UpstreamTransportError('UPSTREAM_REJECTED', status, retryAfter);
      });
      await expect(
        geminiResponseSource(async () => Buffer.from('fixture'), connect)(request, false),
      ).rejects.toMatchObject({ code: 'UPSTREAM_REJECTED', httpStatus: status });
    }

    const controller = new AbortController();
    controller.abort(new DOMException('Timeout', 'TimeoutError'));
    const timeoutConnect = vi.fn(async (_p, _s, sig: AbortSignal) => {
      sig.throwIfAborted();
      return wire('application/json', '{}');
    });
    await expect(
      geminiResponseSource(async () => Buffer.from('fixture'), timeoutConnect)(
        { ...request, signal: controller.signal },
        false,
      ),
    ).rejects.toThrow('Timeout');
  });
});
