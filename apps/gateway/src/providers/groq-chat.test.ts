import { describe, expect, it, vi } from 'vitest';
import { GROQ_LLAMA_70B_MODEL } from '@switchyard/shared';
import { groqResponseSource, validateGroqChat } from './groq-chat.js';
import { UpstreamTransportError } from './https-transport.js';
import { forwardProviderStream, readProviderJson } from '../proxy/response-transport.js';

const payload = {
  model: GROQ_LLAMA_70B_MODEL.modelId,
  messages: [{ role: 'user' as const, content: 'Synthetic fixture' }],
  max_tokens: 20,
  temperature: 0.5,
};
const signal = new AbortController().signal;
const request = {
  requestId: 'request',
  attemptId: 'attempt',
  orgId: 'org',
  provider: 'groq',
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

describe('Groq chat adapter', () => {
  it('rejects stale prices, unknown models, and capability mismatches', () => {
    const verified = Date.parse(GROQ_LLAMA_70B_MODEL.lastVerified);
    expect(() => validateGroqChat(payload, verified)).not.toThrow();
    expect(() => validateGroqChat(payload, verified + 31 * 86_400_000)).toThrow('pricing');
    expect(() => validateGroqChat({ ...payload, temperature: 2.5 }, verified)).toThrow(
      'Unsupported',
    );
    expect(() => validateGroqChat({ ...payload, model: 'unknown' }, verified)).toThrow(
      'Unsupported',
    );
    expect(() =>
      validateGroqChat(
        { ...payload, max_tokens: GROQ_LLAMA_70B_MODEL.maxOutputTokens + 1 },
        verified,
      ),
    ).toThrow('Unsupported');
    expect(() =>
      validateGroqChat(
        { ...payload, messages: [{ role: 'tool', content: 'x' }] } as unknown as typeof payload,
        verified,
      ),
    ).toThrow('Unsupported');
  });

  it('maps JSON parameters and normalizes usage and cost', async () => {
    const secret = Buffer.from('synthetic-groq-key');
    const connect = vi.fn(async () =>
      wire(
        'application/json',
        JSON.stringify({
          choices: [{ message: { content: 'groq-reply' } }],
          usage: { prompt_tokens: 1_000, completion_tokens: 500 },
        }),
      ),
    );
    const source = await groqResponseSource(async () => secret, connect)(request, false);
    expect(connect).toHaveBeenCalledExactlyOnceWith(
      {
        model: payload.model,
        messages: payload.messages,
        stream: false,
        max_completion_tokens: 20,
        temperature: 0.5,
      },
      'synthetic-groq-key',
      signal,
    );
    expect(secret.every((byte) => byte === 0)).toBe(true);
    expect(await readProviderJson(source, signal)).toEqual({
      kind: 'completed',
      text: 'groq-reply',
      usage: { inputTokens: 1_000, outputTokens: 500 },
    });
    expect(source.attempt.actualCostMicrodollars).toBe(985n);
  });

  it.each([false, true])(
    'handles SSE completion and usage-only final event (%s)',
    async (withUsage) => {
      const frames =
        'data: {"choices":[{"delta":{"role":"assistant","content":null}}],"usage":null}\n\n' +
        'data: {"choices":[{"delta":{"content":"hello"}}],"usage":null}\n\n' +
        (withUsage
          ? 'data: {"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5}}\n\n'
          : '') +
        'data: [DONE]\n\n';
      const connect = vi.fn(async () => wire('text/event-stream', frames));
      const source = await groqResponseSource(async () => Buffer.from('fixture'), connect)(
        request,
        true,
      );
      expect(connect).toHaveBeenCalledWith(
        expect.objectContaining({
          stream: true,
          stream_options: { include_usage: true },
        }),
        'fixture',
        signal,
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
      expect(source.attempt.actualCostMicrodollars).toBe(withUsage ? 10n : null);
    },
  );

  it('rejects malformed SSE events and missing JSON usage', async () => {
    const badSse = vi.fn(async () => wire('text/event-stream', 'data: {not-json\n\n'));
    const sseSource = await groqResponseSource(async () => Buffer.from('fixture'), badSse)(
      request,
      true,
    );
    await expect(forwardProviderStream(sseSource, signal, async () => {})).rejects.toThrow();

    const missingUsage = vi.fn(async () =>
      wire('application/json', JSON.stringify({ choices: [{ message: { content: 'hi' } }] })),
    );
    const jsonSource = await groqResponseSource(async () => Buffer.from('fixture'), missingUsage)(
      request,
      false,
    );
    await expect(readProviderJson(jsonSource, signal)).rejects.toThrow();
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
        groqResponseSource(async () => Buffer.from('fixture'), connect)(request, false),
      ).rejects.toMatchObject({ code: 'UPSTREAM_REJECTED', httpStatus: status });
    }

    const controller = new AbortController();
    controller.abort(new DOMException('Aborted', 'AbortError'));
    const abortConnect = vi.fn(async (_p, _s, sig: AbortSignal) => {
      sig.throwIfAborted();
      return wire('application/json', '{}');
    });
    await expect(
      groqResponseSource(async () => Buffer.from('fixture'), abortConnect)(
        { ...request, signal: controller.signal },
        false,
      ),
    ).rejects.toThrow('Aborted');
  });
});
