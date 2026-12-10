import type { ProviderStreamEvent } from '@switchyard/shared';

import { describe, expect, it } from 'vitest';
import { SseParser } from '../proxy/sse-parser.js';
import type { ProviderDispatchRequest, ProviderReplyAdapter } from './contracts.js';
import {
  parseNormalizedProviderReply,
  parseProviderStreamEvent,
  ProviderReplyValidationError,
} from './reply-schema.js';
import { SyntheticMockDispatcher } from './synthetic-mock.js';

const request: ProviderDispatchRequest = {
  provider: 'mock',
  model: 'mock-deterministic-v1',
  orgId: 'test-org',
  requestId: 'test-request',
  attemptId: 'test-attempt',
  hardDeadlineAt: new Date(8_640_000_000_000_000),
};

describe('Phase 3.1 normalized provider contract', () => {
  it('validates both reply modes and usage-only final SSE frames at byte boundaries', async () => {
    const adapter: ProviderReplyAdapter = new SyntheticMockDispatcher();
    const events = [];
    for await (const event of adapter.stream(request)) events.push(parseProviderStreamEvent(event));
    const reply = parseNormalizedProviderReply(await adapter.reply(request));
    expect(reply).toEqual({
      kind: 'completed',
      text: 'Synthetic completion',
      usage: { inputTokens: 16, outputTokens: 32 },
    });
    expect(events).toEqual([
      { kind: 'content', text: 'Synthetic completion' },
      { kind: 'usage', usage: { inputTokens: 16, outputTokens: 32 } },
    ]);

    const decoded: ProviderStreamEvent[] = [];
    const parser = new SseParser((frame) => {
      if (frame.kind === 'data') decoded.push(parseProviderStreamEvent(JSON.parse(frame.data)));
    });
    const wire = events.map((event) => `data: ${JSON.stringify(event)}\r\n\r\n`).join('');
    for (const byte of new TextEncoder().encode(wire + 'data: [DONE]\r\n\r\n')) {
      parser.push(Uint8Array.of(byte));
    }
    expect(parser.finish()).toBe('done');
    expect(decoded).toEqual(events);
  });

  it('emits only a safe error event when the mock fails', async () => {
    const adapter: ProviderReplyAdapter = new SyntheticMockDispatcher({
      defaultScenario: 'failure',
    });
    const reply = { kind: 'error', code: 'UPSTREAM_ERROR' };
    expect(parseNormalizedProviderReply(await adapter.reply(request))).toEqual(reply);
    const events = [];
    for await (const event of adapter.stream(request)) events.push(parseProviderStreamEvent(event));
    expect(events).toEqual([reply]);
  });

  it.each([
    { kind: 'usage', usage: { inputTokens: -1, outputTokens: 0 } },
    { kind: 'usage', usage: { inputTokens: 2 ** 53, outputTokens: 0 } },
    { kind: 'content', text: '' },
    { kind: 'content', text: 'fixture', usage: {} },
    { kind: 'error', code: 'UPSTREAM_ERROR', message: 'private detail' },
    { kind: 'done' },
    null,
  ])('rejects malformed or noncanonical events', (value) => {
    expect(() => parseProviderStreamEvent(value)).toThrow(ProviderReplyValidationError);
  });

  it('preserves absent usage and rejects content attached to an error reply', () => {
    expect(parseNormalizedProviderReply({ kind: 'completed', text: '' })).toEqual({
      kind: 'completed',
      text: '',
    });
    expect(() =>
      parseNormalizedProviderReply({ kind: 'error', code: 'UPSTREAM_ERROR', text: 'fixture' }),
    ).toThrow(ProviderReplyValidationError);
  });
});
