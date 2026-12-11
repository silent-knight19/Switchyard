import { afterEach, describe, expect, it, vi } from 'vitest';
import { setCsrfToken } from '../lib/api-client';
import { classifyPlaygroundError, streamPlaygroundCompletion } from '../lib/playground-stream';

describe('Phase 4.5: Playground Streaming & Recovery', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    setCsrfToken(null);
    vi.restoreAllMocks();
  });

  it('classifies HTTP and network errors into recovery categories', () => {
    expect(classifyPlaygroundError(401, 'Unauthorized').kind).toBe('session_expired');
    expect(classifyPlaygroundError(402, 'Budget exceeded').kind).toBe('budget_denied');
    expect(classifyPlaygroundError(429, 'Too many requests').kind).toBe('rate_limited');
    expect(classifyPlaygroundError(400, 'Invalid model').kind).toBe('unsupported_model');
    expect(classifyPlaygroundError(504, 'Gateway timeout').kind).toBe('timeout');
    expect(classifyPlaygroundError(502, 'Bad gateway').kind).toBe('provider_failure');
    expect(classifyPlaygroundError(0, 'Failed to fetch').kind).toBe('network_error');
  });

  it('streams SSE tokens and usage metrics incrementally with CSRF token', async () => {
    setCsrfToken('csrf-pg-1');
    const encoder = new TextEncoder();
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(encoder.encode('data: {"choices":[{"delta":{"content":"Hello"}}]}\n\n'));
        controller.enqueue(
          encoder.encode(
            'data: {"choices":[{"delta":{"content":" world"}}],"usage":{"prompt_tokens":10,"completion_tokens":2}}\n\n',
          ),
        );
        controller.enqueue(encoder.encode('data: [DONE]\n\n'));
        controller.close();
      },
    });

    const fetchMock = vi.fn().mockResolvedValue(
      new Response(stream, {
        status: 200,
        headers: {
          'content-type': 'text/event-stream',
          'x-switchyard-provider': 'openai',
        },
      }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const tokens: string[] = [];
    let lastTokensOut: number | null = null;
    let lastProvider: string | null = null;

    await streamPlaygroundCompletion({
      model: 'gpt-4o',
      prompt: 'Hi',
      signal: new AbortController().signal,
      onToken: (t) => tokens.push(t),
      onMetrics: (m) => {
        if (m.tokensOut !== undefined) lastTokensOut = m.tokensOut;
        if (m.provider !== undefined) lastProvider = m.provider;
      },
    });

    expect(tokens.join('')).toBe('Hello world');
    expect(lastTokensOut).toBe(2);
    expect(lastProvider).toBe('openai');

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect((init.headers as Headers).get('X-CSRF-Token')).toBe('csrf-pg-1');
    expect(init.credentials).toBe('same-origin');
  });

  it('throws on mid-stream SSE error payload', async () => {
    const encoder = new TextEncoder();
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(
          encoder.encode('data: {"error":{"message":"Upstream stream interrupted"}}\n\n'),
        );
        controller.close();
      },
    });

    globalThis.fetch = vi
      .fn()
      .mockResolvedValue(new Response(stream, { status: 200 })) as unknown as typeof fetch;

    await expect(
      streamPlaygroundCompletion({
        model: 'gpt-4o',
        prompt: 'Hi',
        signal: new AbortController().signal,
        onToken: () => {},
        onMetrics: () => {},
      }),
    ).rejects.toThrow('Upstream stream interrupted');
  });
});
