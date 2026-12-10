import { describe, expect, it, vi } from 'vitest';
import { OPENAI_CHAT_MODEL } from '@switchyard/shared';
import { openAiResponseSource, validateOpenAiChat } from './openai-chat.js';
import { forwardProviderStream, readProviderJson } from '../proxy/response-transport.js';

const payload = {
  model: OPENAI_CHAT_MODEL.modelId,
  messages: [{ role: 'user' as const, content: 'Synthetic fixture' }],
  max_tokens: 20,
};
const signal = new AbortController().signal;
const request = {
  requestId: 'request',
  attemptId: 'attempt',
  orgId: 'org',
  provider: 'openai',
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

describe('OpenAI chat adapter', () => {
  it('rejects stale prices, unknown models, and unsupported parameters', () => {
    const verified = Date.parse(OPENAI_CHAT_MODEL.lastVerified);
    expect(() => validateOpenAiChat(payload, verified)).not.toThrow();
    expect(() => validateOpenAiChat(payload, verified + 31 * 86_400_000)).toThrow('pricing');
    expect(() => validateOpenAiChat({ ...payload, temperature: 0 }, verified)).toThrow(
      'Unsupported',
    );
    expect(() => validateOpenAiChat({ ...payload, model: 'unknown' }, verified)).toThrow(
      'Unsupported',
    );
  });

  it('maps JSON parameters and accounts for verified cached usage', async () => {
    const secret = Buffer.from('synthetic-fixture');
    const connect = vi.fn(async () =>
      wire(
        'application/json',
        JSON.stringify({
          choices: [{ message: { content: 'sample' } }],
          usage: {
            prompt_tokens: 100,
            completion_tokens: 10,
            prompt_tokens_details: { cached_tokens: 80 },
          },
        }),
      ),
    );
    const source = await openAiResponseSource(async () => secret, connect)(request, false);
    expect(connect).toHaveBeenCalledExactlyOnceWith(
      {
        model: payload.model,
        messages: payload.messages,
        stream: false,
        max_completion_tokens: 20,
        reasoning_effort: 'none',
        store: false,
      },
      'synthetic-fixture',
      signal,
    );
    expect(secret.every((byte) => byte === 0)).toBe(true);
    expect(await readProviderJson(source, signal)).toEqual({
      kind: 'completed',
      text: 'sample',
      usage: { inputTokens: 100, outputTokens: 10 },
    });
    expect(source.attempt.actualCostMicrodollars).toBe(66n);
  });

  it.each([false, true])('keeps completed usage separate from content (%s)', async (withUsage) => {
    const frames =
      'data: {"choices":[{"delta":{"role":"assistant","content":null}}],"usage":null}\n\n' +
      'data: {"choices":[{"delta":{"content":"hello"}}],"usage":null}\n\n' +
      (withUsage
        ? 'data: {"choices":[],"usage":{"prompt_tokens":4,"completion_tokens":1}}\n\n'
        : '') +
      'data: [DONE]\n\n';
    const connect = vi.fn(async () => wire('text/event-stream', frames));
    const source = await openAiResponseSource(async () => Buffer.from('fixture'), connect)(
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
      ...(withUsage ? [{ kind: 'usage', usage: { inputTokens: 4, outputTokens: 1 } }] : []),
    ]);
    expect(source.attempt.actualCostMicrodollars).toBe(withUsage ? 8n : null);
  });
});
