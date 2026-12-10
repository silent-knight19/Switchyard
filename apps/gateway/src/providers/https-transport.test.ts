import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { request } from 'node:https';
import { createOpenAiTransport, upstreamLimits } from './https-transport.js';

vi.mock('node:https', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:https')>();
  return { ...actual, request: vi.fn() };
});

const payload = { model: 'approved', messages: [] };
const signal = new AbortController().signal;

function socketFixture() {
  const socket = new EventEmitter();
  const outgoing = Object.assign(new EventEmitter(), {
    end: vi.fn(),
    destroy: vi.fn(() => outgoing.emit('close')),
  });
  vi.mocked(request).mockReturnValue(outgoing as unknown as ReturnType<typeof request>);
  return {
    outgoing,
    connected() {
      outgoing.emit('socket', socket);
      socket.emit('secureConnect');
    },
    respond(statusCode: number, headers: Record<string, string> = {}) {
      const incoming = Object.assign(Readable.from(['{}']), {
        statusCode,
        headers: { 'content-type': 'application/json', ...headers },
      });
      outgoing.emit('response', incoming);
      return incoming;
    },
  };
}

describe('fixed provider HTTPS transport', () => {
  afterEach(() => {
    vi.clearAllMocks();
    vi.useRealTimers();
  });

  it('rejects an unapproved/path-like model before opening a socket', async () => {
    const model = 'https://127.0.0.1/private';
    const open = createOpenAiTransport(new Set(['approved', model]));
    await expect(open({ model }, 'fixture-secret', signal)).rejects.toMatchObject({
      code: 'MODEL_NOT_SUPPORTED',
    });
    await expect(open({ model: 'unknown' }, 'fixture-secret', signal)).rejects.toMatchObject({
      code: 'MODEL_NOT_SUPPORTED',
    });
    expect(request).not.toHaveBeenCalled();
  });

  it('sets only provider-owned outbound headers and exposes no upstream headers', async () => {
    const { outgoing, connected, respond } = socketFixture();
    const open = createOpenAiTransport(new Set(['approved']));
    const response = open(payload, 'fixture-secret', signal);
    connected();
    respond(200, { 'set-cookie': 'private=fixture', authorization: 'fixture-upstream' });
    expect(request).toHaveBeenCalledExactlyOnceWith(
      'https://api.openai.com/v1/chat/completions',
      expect.objectContaining({
        maxHeaderSize: upstreamLimits.headerBytes,
        rejectUnauthorized: true,
        headers: {
          authorization: 'Bearer fixture-secret',
          accept: 'application/json',
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(JSON.stringify(payload)),
          'accept-encoding': 'identity',
        },
      }),
    );
    const body = await response;
    expect(Object.keys(body).sort()).toEqual(['bytes', 'contentType', 'failure']);
    outgoing.emit('close');
  });

  it.each([301, 302, 307, 308])(
    'destroys a %i redirect without following Location',
    async (code) => {
      const { outgoing, connected, respond } = socketFixture();
      const response = createOpenAiTransport(new Set(['approved']))(
        payload,
        'fixture-secret',
        signal,
      );
      connected();
      const incoming = respond(code, { location: 'https://169.254.169.254/private' });
      await expect(response).rejects.toMatchObject({ code: 'UPSTREAM_REJECTED' });
      expect(outgoing.destroy).toHaveBeenCalledOnce();
      expect(incoming.destroyed).toBe(true);
      expect(request).toHaveBeenCalledOnce();
    },
  );

  it.each([false, true])(
    'bounds connection and headers time and rejects queueing (connected=%s)',
    async (connected) => {
      vi.useFakeTimers();
      const fixture = socketFixture();
      const open = createOpenAiTransport(new Set(['approved']), {
        ...upstreamLimits,
        connections: 1,
        connectMs: 10,
        headersMs: 20,
      });
      const response = open(payload, 'fixture-secret', signal);
      const failed = expect(response).rejects.toMatchObject({ name: 'TimeoutError' });
      if (connected) fixture.connected();
      await expect(open(payload, 'fixture-secret', signal)).rejects.toMatchObject({
        code: 'UPSTREAM_BUSY',
      });
      await vi.advanceTimersByTimeAsync(connected ? 20 : 10);
      await failed;
      expect(fixture.outgoing.destroy).toHaveBeenCalledOnce();
    },
  );

  it('sanitizes TLS/HTTP parser errors', async () => {
    const { outgoing } = socketFixture();
    const response = createOpenAiTransport(new Set(['approved']))(
      payload,
      'fixture-secret',
      signal,
    );
    outgoing.emit('error', new Error('upstream-private-parser-error'));
    await expect(response).rejects.toThrow(/^UPSTREAM_REJECTED$/);
  });
});
