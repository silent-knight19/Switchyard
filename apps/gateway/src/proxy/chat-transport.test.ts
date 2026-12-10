import { EventEmitter } from 'node:events';
import { createServer, request as httpRequest, type ServerResponse } from 'node:http';
import fastify from 'fastify';
import { describe, expect, it, vi } from 'vitest';
import { loopbackMockResponseSource } from '../providers/loopback-mock.js';
import { upstreamLimits } from '../providers/https-transport.js';
import {
  mockResponseSource,
  registerPrivateChatRoute,
  type OpenSyntheticResponse,
} from './chat-transport.js';
import {
  forwardProviderStream,
  MAX_JSON_REPLY_BYTES,
  readProviderJson,
  writeWithBackpressure,
} from './response-transport.js';
import { SyntheticMockDispatcher } from '../providers/synthetic-mock.js';
import type {
  AdmissionOrchestrator,
  AdmitAndDispatchResult,
} from '../services/admission-orchestrator.js';
import type { NormalizedAttemptResult } from '../providers/contracts.js';

const encode = (data: string) => new TextEncoder().encode(data);
const frame = 'data: {"kind":"content","text":"hello"}\n\n';
const body = {
  model: 'mock-deterministic-v1',
  messages: [{ role: 'user' as const, content: 'fixture' }],
};
const success: NormalizedAttemptResult = {
  outcome: 'completed',
  httpStatus: 200,
  tokensIn: 1,
  tokensOut: 1,
  actualCostMicrodollars: 2n,
  durationMs: 1,
  errorCode: null,
};

function fixture(
  open: OpenSyntheticResponse = mockResponseSource(new SyntheticMockDispatcher()),
  log?: (message: string) => void,
) {
  const app = fastify({ logger: log ? { stream: { write: log } } : false });
  const finalized: NormalizedAttemptResult[] = [];
  app.addHook('onRequest', async (request) => {
    request.principal = {
      type: 'virtual_key',
      orgId: 'org',
      keyId: 'key',
      keyPolicy: {
        allowedModels: [body.model],
        rpmLimit: 60,
        tpmLimit: 10000,
        concurrentStreamLimit: 1,
        exactCacheEnabled: false,
        semanticCacheEnabled: false,
        piiRedactionEnabled: false,
        storePayloads: false,
      },
    };
  });
  const admission: Pick<AdmissionOrchestrator, 'admitAndDispatch'> = {
    async admitAndDispatch(input, dispatcher) {
      const attemptResult = await dispatcher!.dispatch({
        orgId: 'org',
        attemptId: 'attempt',
        requestId: 'request',
        model: body.model,
        payload: body,
        provider: 'mock',
        hardDeadlineAt: input.hardDeadlineAt,
        ...(input.signal ? { signal: input.signal } : {}),
      });
      finalized.push(attemptResult);
      return { attemptResult } as AdmitAndDispatchResult;
    },
  };
  registerPrivateChatRoute(app, admission, open, 'http://127.0.0.1:3000');
  return { app, finalized };
}

describe('Phase 3.2 Fastify transport', () => {
  it.each([true, false])('finishes a normal request exactly once (stream=%s)', async (stream) => {
    const { app, finalized } = fixture();
    try {
      const response = await app.inject({
        method: 'POST',
        url: '/v1/chat/completions',
        payload: { ...body, stream },
      });
      expect(response.statusCode).toBe(200);
      expect(finalized.map((attempt) => attempt.outcome)).toEqual(['completed']);
      if (stream) {
        expect(response.headers['content-type']).toMatch(/^text\/event-stream/);
        expect(response.body.match(/data: \[DONE\]/g)).toHaveLength(1);
        expect(response.body).toContain('chat.completion.chunk');
      } else {
        expect(response.json()).toMatchObject({
          object: 'chat.completion',
          choices: [{ message: { role: 'assistant', content: 'Synthetic completion' } }],
        });
      }
    } finally {
      await app.close();
    }
  });

  it.each([false, true])(
    'aborts at the first-token or inactivity limit (headers=%s)',
    async (headers) => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      let notifyStarted!: (signal: AbortSignal) => void;
      const waitStarted = new Promise<AbortSignal>((resolve) => {
        notifyStarted = resolve;
      });
      const { app, finalized } = fixture(async (request) => {
        if (!headers) {
          notifyStarted(request.signal!);
          return new Promise(() => {});
        }
        return {
          attempt: success,
          contentType: 'text/event-stream',
          bytes: (async function* () {
            notifyStarted(request.signal!);
            await new Promise(() => {});
            yield encode(frame);
          })(),
        };
      });
      try {
        const response = Promise.resolve(
          app.inject({
            method: 'POST',
            url: '/v1/chat/completions',
            payload: { ...body, stream: true },
          }),
        );
        const signal = await waitStarted;
        await vi.advanceTimersByTimeAsync(
          headers ? upstreamLimits.idleMs : upstreamLimits.firstTokenMs,
        );
        expect((await response).statusCode).toBe(504);
        expect(signal.aborted).toBe(true);
        expect(finalized).toHaveLength(1);
        expect(finalized[0]).toMatchObject({
          outcome: 'pre_token_timeout',
          actualCostMicrodollars: null,
          errorCode: 'UPSTREAM_TIMEOUT',
        });
      } finally {
        vi.useRealTimers();
        await app.close();
      }
    },
  );

  it('returns a fixed error for invalid JSON and marks the response no-store', async () => {
    const entries: string[] = [];
    const { app, finalized } = fixture(undefined, (message) => entries.push(message));
    try {
      const response = await app.inject({
        method: 'POST',
        url: '/v1/chat/completions',
        headers: { 'content-type': 'application/json' },
        payload: 'private-input-sentinel',
      });
      expect(response.statusCode).toBe(400);
      expect(response.json()).toEqual({ error: { code: 'INVALID_REQUEST' } });
      expect(response.headers['cache-control']).toBe('no-store');
      expect(finalized).toEqual([]);
      expect(entries.join('')).toContain('INVALID_REQUEST');
      expect(entries.join('')).not.toContain('private-input-sentinel');
    } finally {
      await app.close();
    }
  });

  it('keeps client credentials and provider cookies on their respective sides of HTTP', async () => {
    const seen: Record<string, string | string[] | undefined>[] = [];
    const upstream = createServer((request, response) => {
      seen.push(request.headers);
      request.resume();
      response.writeHead(200, {
        'content-type': 'application/json',
        'set-cookie': 'provider-private=fixture',
        'x-provider-private': 'fixture',
      });
      response.end(
        JSON.stringify({
          choices: [{ message: { content: 'fixture reply' } }],
          usage: { prompt_tokens: 1, completion_tokens: 1 },
        }),
      );
    });
    await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', resolve));
    const address = upstream.address();
    if (!address || typeof address === 'string') throw new Error('Missing upstream port');
    const { app } = fixture(loopbackMockResponseSource(address.port));
    try {
      const response = await app.inject({
        method: 'POST',
        url: '/v1/chat/completions',
        headers: {
          authorization: 'Bearer caller-fixture',
          cookie: 'caller=fixture',
          host: 'untrusted-host.test',
          'x-forwarded-host': 'untrusted-host.test',
        },
        payload: body,
      });
      expect(response.statusCode).toBe(200);
      expect(seen).toHaveLength(1);
      const headers = seen[0]!;
      expect(headers.host).toBe(`127.0.0.1:${address.port}`);
      expect(headers.authorization).toBeUndefined();
      expect(headers.cookie).toBeUndefined();
      expect(headers['x-forwarded-host']).toBeUndefined();
      expect(response.headers['set-cookie']).toBeUndefined();
      expect(response.headers['x-provider-private']).toBeUndefined();
    } finally {
      await app.close();
      await new Promise<void>((resolve) => upstream.close(() => resolve()));
    }
  });

  it('aborts nonstream upstream on premature client close and finalizes exactly once', async () => {
    let notify!: () => void;
    const started = new Promise<void>((resolve) => {
      notify = resolve;
    });
    let upstreamSignal: AbortSignal | undefined;
    const { app, finalized } = fixture(async ({ signal }) => {
      upstreamSignal = signal;
      notify();
      return new Promise((_, reject) => {
        signal?.addEventListener('abort', () => reject(signal.reason), { once: true });
      });
    });
    try {
      const base = await app.listen({ host: '127.0.0.1', port: 0 });
      const req = httpRequest(`${base}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
      });
      req.on('error', () => {});
      req.end(JSON.stringify({ ...body, stream: false }));
      await started;
      req.destroy();
      await expect.poll(() => finalized.map(({ outcome }) => outcome)).toEqual(['client_aborted']);
      expect(upstreamSignal?.aborted).toBe(true);
    } finally {
      await app.close();
    }
  });

  it('limits buffered bytes and process RSS with a paused loopback reader', async () => {
    const frames = 1024;
    const chunk = encode(
      `data: ${JSON.stringify({ kind: 'content', text: 'x'.repeat(16_384) })}\n\n`,
    );
    let produced = 0;
    let producedWhilePaused = 0;
    let received = 0;
    const { app, finalized } = fixture(async () => ({
      contentType: 'text/event-stream',
      attempt: success,
      bytes: (async function* () {
        for (let index = 0; index < frames; index++) {
          produced++;
          yield chunk;
        }
        yield encode('data: [DONE]\n\n');
      })(),
    }));
    const baseRss = process.memoryUsage.rss();
    let peakRss = baseRss;
    const rssTimer = setInterval(() => {
      peakRss = Math.max(peakRss, process.memoryUsage.rss());
    }, 5);
    try {
      const base = await app.listen({ host: '127.0.0.1', port: 0 });
      await new Promise<void>((resolve, reject) => {
        const req = httpRequest(
          `${base}/v1/chat/completions`,
          {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
          },
          (response) => {
            expect(response.statusCode).toBe(200);
            response.once('data', () => {
              response.pause();
              setTimeout(() => {
                producedWhilePaused = produced;
                response.resume();
              }, 50);
            });
            response.on('data', (bytes: Buffer) => {
              received += bytes.byteLength;
            });
            response.once('end', resolve);
            response.once('error', reject);
          },
        );
        req.once('error', reject);
        req.end(JSON.stringify({ ...body, stream: true }));
      });
      expect(received).toBeGreaterThan(16 * 1024 * 1024);
      expect(producedWhilePaused).toBeGreaterThan(0);
      expect(producedWhilePaused).toBeLessThan(frames / 2);
      expect(peakRss - baseRss).toBeLessThan(96 * 1024 * 1024);
      expect(finalized.map(({ outcome }) => outcome)).toEqual(['completed']);
    } finally {
      clearInterval(rssTimer);
      await app.close();
    }
  });

  it('emits a safe terminal SSE error after already committed content', async () => {
    const { app, finalized } = fixture(async () => ({
      contentType: 'text/event-stream',
      attempt: success,
      bytes: (async function* () {
        yield encode(frame);
        throw new Error('private upstream error');
      })(),
    }));
    try {
      const response = await app.inject({
        method: 'POST',
        url: '/v1/chat/completions',
        payload: { ...body, stream: true },
      });
      expect(finalized.map((attempt) => attempt.outcome)).toEqual(['mid_stream_error']);
      expect(response.body).toContain('UPSTREAM_ERROR');
      expect(response.body).not.toContain('private upstream error');
      expect(response.body.match(/data: \[DONE\]/g)).toHaveLength(1);
    } finally {
      await app.close();
    }
  });

  it('propagates an upstream failure while waiting for downstream drain', async () => {
    const upstream = new AbortController();
    const raw = Object.assign(new EventEmitter(), {
      writableNeedDrain: true,
      write: () => false,
    });
    const pending = writeWithBackpressure(
      raw as unknown as ServerResponse,
      'chunk',
      upstream.signal,
    );
    const failure = new Error('upstream disconnected');
    upstream.abort(failure);
    await expect(pending).rejects.toBe(failure);
    expect(raw.listenerCount('drain')).toBe(0);
  });

  it.each([false, true])(
    'aborts upstream and settles once on socket close or shutdown (%s)',
    async (shutdown) => {
      let observedAbort = false;
      const { app, finalized } = fixture(async ({ signal }) => {
        signal!.addEventListener(
          'abort',
          () => {
            observedAbort = true;
          },
          { once: true },
        );
        return {
          contentType: 'text/event-stream',
          attempt: success,
          bytes: (async function* () {
            yield encode(frame);
            if (!signal!.aborted)
              await new Promise<void>((resolve) => {
                signal!.addEventListener('abort', () => resolve(), { once: true });
              });
          })(),
        };
      });
      try {
        const base = await app.listen({ host: '127.0.0.1', port: 0 });
        await new Promise<void>((resolve, reject) => {
          const req = httpRequest(
            `${base}/v1/chat/completions`,
            {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
            },
            (response) =>
              response.once('data', () => {
                if (shutdown) {
                  response.resume();
                  void app.close().then(resolve, reject);
                } else {
                  response.destroy();
                  resolve();
                }
              }),
          );
          req.once('error', reject);
          req.end(JSON.stringify({ ...body, stream: true }));
        });
        await expect
          .poll(() => finalized.map((attempt) => attempt.outcome))
          .toEqual([shutdown ? 'interrupted' : 'client_aborted']);
        expect(observedAbort).toBe(true);
      } finally {
        await app.close();
      }
    },
  );
});

describe('Phase 3.2 bounded response I/O', () => {
  it('does not pull another upstream chunk while downstream waits for drain', async () => {
    const controller = new AbortController();
    const raw = Object.assign(new EventEmitter(), {
      destroyed: false,
      writableEnded: false,
      writableNeedDrain: true,
      write: () => false,
    });
    let pulls = 0;
    let notify!: () => void;
    const writing = new Promise<void>((resolve) => {
      notify = resolve;
    });
    const forwarded = forwardProviderStream(
      {
        contentType: 'text/event-stream',
        bytes: (async function* () {
          pulls++;
          yield encode(frame);
          pulls++;
          yield encode('data: [DONE]\n\n');
        })(),
      },
      controller.signal,
      async () => {
        const drained = writeWithBackpressure(
          raw as unknown as ServerResponse,
          'chunk',
          controller.signal,
        );
        notify();
        await drained;
      },
    );
    await writing;
    expect(pulls).toBe(1);
    raw.writableNeedDrain = false;
    raw.emit('drain');
    await expect(forwarded).resolves.toBe(true);
    expect(pulls).toBe(2);
    expect(raw.listenerCount('close')).toBe(0);
  });

  it('cleans up drain listeners when aborted', async () => {
    const controller = new AbortController();
    const raw = Object.assign(new EventEmitter(), { writableNeedDrain: true, write: () => false });
    const pending = writeWithBackpressure(
      raw as unknown as ServerResponse,
      'chunk',
      controller.signal,
    );
    controller.abort();
    await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
    expect(raw.listenerCount('drain')).toBe(0);
  });

  it('aborts a stalled upstream read at the request deadline', async () => {
    const controller = new AbortController();
    let release!: () => void;
    const read = new Promise<void>((resolve) => {
      release = resolve;
    });
    const pending = readProviderJson(
      {
        contentType: 'application/json',
        bytes: (async function* () {
          await read;
          yield encode('{}');
        })(),
      },
      controller.signal,
    );
    try {
      controller.abort(new DOMException('Deadline elapsed', 'TimeoutError'));
      await expect(pending).rejects.toMatchObject({ name: 'TimeoutError' });
    } finally {
      release();
    }
  });

  it('rejects an oversized non-streaming response before parsing JSON', async () => {
    const signal = new AbortController().signal;
    await expect(
      readProviderJson(
        {
          contentType: 'application/json',
          bytes: (async function* () {
            yield new Uint8Array(MAX_JSON_REPLY_BYTES);
            yield Uint8Array.of(1);
          })(),
        },
        signal,
      ),
    ).rejects.toMatchObject({ code: 'BODY_TOO_LARGE' });
  });
});
