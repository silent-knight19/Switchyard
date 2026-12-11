import { describe, expect, it, vi } from 'vitest';
import fastify from 'fastify';
import { registerPlaygroundRoutes } from './playground.js';

describe('SW-4.5.1: Playground chat completion route', () => {
  it('validates input and returns 400 for missing model or messages', async () => {
    const app = fastify();
    app.addHook('onRequest', async (req) => {
      req.principal = {
        type: 'browser',
        userId: 'u1',
        orgId: 'org-1',
        role: 'member',
      };
    });

    await registerPlaygroundRoutes(app);

    const r1 = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      payload: { model: '', messages: [] },
    });
    expect(r1.statusCode).toBe(400);

    const r2 = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      payload: { model: 'gpt-4o', messages: [] },
    });
    expect(r2.statusCode).toBe(400);

    const unavailable = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      payload: { model: 'gpt-4o', messages: [{ role: 'user', content: 'hi' }] },
    });
    expect(unavailable.statusCode).toBe(503);

    await app.close();
  });

  it('routes non-streaming and streaming SSE requests with AbortSignal', async () => {
    const app = fastify();
    app.addHook('onRequest', async (req) => {
      req.principal = {
        type: 'browser',
        userId: 'u1',
        orgId: 'org-1',
        role: 'admin',
      };
    });

    const handler = vi.fn(async ({ request, signal }, reply) => {
      expect(signal).toBeInstanceOf(AbortSignal);
      expect(signal.aborted).toBe(false);
      if (request.stream) {
        reply.hijack();
        reply.raw.writeHead(200, { 'content-type': 'text/event-stream' });
        reply.raw.write('data: {"choices":[{"delta":{"content":"hi"}}]}\n\n');
        reply.raw.write('data: [DONE]\n\n');
        reply.raw.end();
        return;
      }
      return reply.status(200).send({ id: 'ok', model: request.model });
    });

    await registerPlaygroundRoutes(app, { handler });

    const nonStream = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      payload: { model: 'gpt-4o', messages: [{ role: 'user', content: 'hi' }], stream: false },
    });
    expect(nonStream.statusCode).toBe(200);
    expect(nonStream.json()).toEqual({ id: 'ok', model: 'gpt-4o' });

    const streamRes = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      payload: { model: 'gpt-4o', messages: [{ role: 'user', content: 'hi' }], stream: true },
    });
    expect(streamRes.statusCode).toBe(200);
    expect(streamRes.headers['content-type']).toContain('text/event-stream');
    expect(streamRes.body).toContain('data: [DONE]');

    await app.close();
  });
});
