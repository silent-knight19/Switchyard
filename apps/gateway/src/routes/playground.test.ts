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

  it('executes real admission + provider dispatch for non-streaming and streaming SSE', async () => {
    const app = fastify();
    app.addHook('onRequest', async (req) => {
      req.principal = {
        type: 'browser',
        userId: 'u1',
        orgId: 'org-1',
        role: 'member',
      };
    });

    const admission = {
      admitAndDispatch: vi.fn(async (_input, dispatcher) => {
        const attempt = await dispatcher.dispatch({
          model: 'gemini-2.5-flash-lite',
          orgId: 'org-1',
          requestId: 'req-1',
        } as never);
        return {
          status: 'completed',
          actualUsage: attempt.usage,
          attemptResult: attempt,
        };
      }),
    };

    const open = vi.fn(async (_req, stream: boolean) => {
      const encoder = new TextEncoder();
      return {
        contentType: stream ? 'text/event-stream' : 'application/json',
        bytes: (async function* () {
          if (stream) {
            yield encoder.encode(`data: ${JSON.stringify({ kind: 'content', text: 'hello' })}\n\n`);
            yield encoder.encode('data: [DONE]\n\n');
          } else {
            yield encoder.encode(
              JSON.stringify({
                kind: 'completed',
                text: 'hello',
                usage: { inputTokens: 2, outputTokens: 3 },
              }),
            );
          }
        })(),
        attempt: {
          provider: 'gemini',
          model: 'gemini-2.5-flash-lite',
          outcome: 'completed' as const,
          usage: { inputTokens: 2, outputTokens: 3, totalTokens: 5 },
          latencyMs: 5,
        },
      };
    });

    await registerPlaygroundRoutes(app, { admission: admission as never, open: open as never });

    const nonStream = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      payload: {
        model: 'gemini-2.5-flash-lite',
        messages: [{ role: 'user', content: 'hi' }],
        stream: false,
      },
    });
    expect(nonStream.statusCode).toBe(200);
    expect(nonStream.json()).toMatchObject({
      object: 'chat.completion',
      model: 'gemini-2.5-flash-lite',
      choices: [{ index: 0, message: { role: 'assistant', content: 'hello' } }],
    });

    const streamRes = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      payload: {
        model: 'gemini-2.5-flash-lite',
        messages: [{ role: 'user', content: 'hi' }],
        stream: true,
      },
    });
    expect(streamRes.statusCode).toBe(200);
    expect(streamRes.headers['content-type']).toContain('text/event-stream');
    expect(streamRes.body).toContain('hello');
    expect(streamRes.body).toContain('data: [DONE]');

    await app.close();
  });

  it('rejects unapproved models with 400 MODEL_NOT_SUPPORTED without touching DB or admission', async () => {
    const app = fastify();
    app.addHook('onRequest', async (req) => {
      req.principal = {
        type: 'browser',
        userId: 'u1',
        orgId: '00000000-0000-0000-0000-000000000001',
        role: 'member',
      };
    });

    const admission = { admitAndDispatch: vi.fn() };
    const open = vi.fn();
    const pool = { connect: vi.fn() };

    await registerPlaygroundRoutes(app, {
      admission: admission as never,
      open: open as never,
      pool: pool as never,
    });

    const res = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      payload: { model: 'unapproved-model-x', messages: [{ role: 'user', content: 'hi' }] },
    });

    expect(res.statusCode).toBe(400);
    expect(res.json()).toMatchObject({ error: 'MODEL_NOT_SUPPORTED' });
    expect(admission.admitAndDispatch).not.toHaveBeenCalled();
    expect(pool.connect).not.toHaveBeenCalled();

    await app.close();
  });

  it('issues and revokes a short-lived DB-backed virtual key scoped to server-derived orgId', async () => {
    const orgId = '00000000-0000-0000-0000-000000000001';
    const userId = '00000000-0000-0000-0000-000000000002';
    const app = fastify();
    app.addHook('onRequest', async (req) => {
      req.principal = {
        type: 'browser',
        userId,
        orgId,
        role: 'member',
      };
    });

    const queries: Array<{ sql: string; params: unknown[] | undefined }> = [];
    const client = {
      query: vi.fn(
        async (sqlOrConfig: string | { text: string; values?: unknown[] }, params?: unknown[]) => {
          const sql = typeof sqlOrConfig === 'string' ? sqlOrConfig : sqlOrConfig.text;
          const values = typeof sqlOrConfig === 'string' ? params : sqlOrConfig.values;
          queries.push({ sql, params: values });
          if (sql === 'COMMIT') {
            return { command: 'COMMIT', rows: [] };
          }
          return { command: 'SELECT', rows: [] };
        },
      ),
      release: vi.fn(),
    };
    const pool = {
      connect: vi.fn(async () => client),
    };

    let capturedKeyId = '';
    let capturedOrgId = '';
    let capturedAllowedModels: readonly string[] = [];

    const admission = {
      admitAndDispatch: vi.fn(async (input, dispatcher) => {
        capturedKeyId = input.principal.keyId;
        capturedOrgId = input.principal.orgId;
        capturedAllowedModels = input.principal.keyPolicy.allowedModels;
        const attempt = await dispatcher.dispatch({
          model: 'mock-deterministic-v1',
          provider: 'mock',
          orgId: input.principal.orgId,
          requestId: 'req-db-1',
        } as never);
        return {
          requestId: 'req-db-1',
          attemptId: 'att-1',
          billingPeriod: '2026-12',
          logicalRequest: {
            requestId: 'req-db-1',
            finalProvider: 'mock',
            finalModel: 'mock-deterministic-v1',
            attemptCount: 1,
          },
          attemptResult: attempt,
        };
      }),
    };

    const open = vi.fn(async () => ({
      contentType: 'application/json',
      bytes: (async function* () {
        yield new TextEncoder().encode(
          JSON.stringify({
            kind: 'completed',
            text: 'ok',
            usage: { inputTokens: 1, outputTokens: 1 },
          }),
        );
      })(),
      attempt: {
        provider: 'mock',
        model: 'mock-deterministic-v1',
        outcome: 'completed' as const,
        tokensIn: 1,
        tokensOut: 1,
        durationMs: 2,
        actualCostMicrodollars: 1n,
        httpStatus: 200,
        errorCode: null,
      },
    }));

    await registerPlaygroundRoutes(app, {
      admission: admission as never,
      open: open as never,
      pool: pool as never,
    });

    const res = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      payload: {
        model: 'mock-deterministic-v1',
        messages: [{ role: 'user', content: 'hi' }],
        stream: false,
      },
    });

    expect(res.statusCode).toBe(200);
    expect(res.headers['x-request-id']).toBe('req-db-1');
    expect(res.headers['x-switchyard-provider']).toBe('mock');
    expect(res.headers['x-switchyard-fallback']).toBe('false');
    expect(capturedOrgId).toBe(orgId);
    expect(capturedKeyId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    );
    expect(capturedAllowedModels).toContain('mock-deterministic-v1');

    const insertCall = queries.find((q) => q.sql.includes('INSERT INTO public.virtual_keys'));
    expect(insertCall).toBeDefined();
    expect(insertCall!.params![0]).toBe(capturedKeyId);
    expect(insertCall!.params![1]).toBe(orgId);
    expect(String(insertCall!.params![3])).toMatch(/^pg_ephem_/);

    const revokeCall = queries.find((q) => q.sql.includes('UPDATE public.virtual_keys'));
    expect(revokeCall).toBeDefined();
    expect(revokeCall!.params).toEqual([capturedKeyId, orgId]);

    await app.close();
  });

  it('never returns empty HTTP 200 when upstream fails (non-streaming and pre-token streaming)', async () => {
    const app = fastify();
    app.addHook('onRequest', async (req) => {
      req.principal = {
        type: 'browser',
        userId: 'u1',
        orgId: '00000000-0000-0000-0000-000000000001',
        role: 'member',
      };
    });

    const admission = {
      admitAndDispatch: vi.fn(async (_input, dispatcher) => {
        const attempt = await dispatcher.dispatch({
          model: 'mock-deterministic-v1',
          provider: 'mock',
          orgId: '00000000-0000-0000-0000-000000000001',
          requestId: 'req-fail-1',
        } as never);
        return {
          requestId: 'req-fail-1',
          attemptId: 'att-fail-1',
          billingPeriod: '2026-12',
          logicalRequest: {
            requestId: 'req-fail-1',
            finalProvider: 'mock',
            finalModel: 'mock-deterministic-v1',
            attemptCount: 1,
          },
          attemptResult: attempt,
        };
      }),
    };

    const open = vi.fn(async () => {
      throw new Error('upstream connection refused');
    });

    await registerPlaygroundRoutes(app, { admission: admission as never, open: open as never });

    const nonStreamFail = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      payload: {
        model: 'mock-deterministic-v1',
        messages: [{ role: 'user', content: 'hi' }],
        stream: false,
      },
    });
    expect(nonStreamFail.statusCode).toBe(502);
    expect(nonStreamFail.json()).toMatchObject({ statusCode: 502, error: 'UPSTREAM_ERROR' });

    const streamFail = await app.inject({
      method: 'POST',
      url: '/api/playground/chat/completions',
      payload: {
        model: 'mock-deterministic-v1',
        messages: [{ role: 'user', content: 'hi' }],
        stream: true,
      },
    });
    expect(streamFail.statusCode).toBe(502);
    expect(streamFail.json()).toMatchObject({ statusCode: 502, error: 'UPSTREAM_ERROR' });

    await app.close();
  });
});
