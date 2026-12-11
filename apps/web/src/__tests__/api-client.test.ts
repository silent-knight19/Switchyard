import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  fetchSession,
  getCsrfToken,
  getObservabilityAggregates,
  getUsageSummary,
  loginWithCredentials,
  logoutSession,
  setCsrfToken,
} from '../lib/api-client';
import { ApiClientError } from '../lib/types';

describe('api-client', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    setCsrfToken(null);
    vi.restoreAllMocks();
  });

  it('loginWithCredentials stores CSRF token in memory and sends same-origin credentials', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          userId: 'u-1',
          orgId: 'o-1',
          email: 'admin@example.com',
          role: 'admin',
          csrfToken: 'csrf-token-123',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const principal = await loginWithCredentials('admin@example.com', 'secret');
    expect(principal.userId).toBe('u-1');
    expect(getCsrfToken()).toBe('csrf-token-123');
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/auth/login',
      expect.objectContaining({
        method: 'POST',
        credentials: 'same-origin',
      }),
    );
  });

  it('loginWithCredentials maps 401 to INVALID_CREDENTIALS', async () => {
    globalThis.fetch = vi
      .fn()
      .mockResolvedValue(
        new Response(JSON.stringify({ message: 'Invalid email or password' }), { status: 401 }),
      ) as unknown as typeof fetch;

    await expect(loginWithCredentials('a@b.com', 'bad')).rejects.toMatchObject({
      name: 'ApiClientError',
      status: 401,
      code: 'INVALID_CREDENTIALS',
    });
  });

  it('logoutSession attaches X-CSRF-Token and clears in-memory token', async () => {
    setCsrfToken('csrf-abc');
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    await logoutSession();
    expect(getCsrfToken()).toBeNull();

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Headers;
    expect(headers.get('X-CSRF-Token')).toBe('csrf-abc');
  });

  it('restores the CSRF token once for overlapping browser session checks', async () => {
    const user = { userId: 'u-1', orgId: 'o-1', role: 'admin' };
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(Response.json(user))
      .mockResolvedValueOnce(Response.json({ csrfToken: 'restored-token' }));
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    await expect(Promise.all([fetchSession(), fetchSession()])).resolves.toEqual([user, user]);
    expect(fetchMock.mock.calls.map(([path]) => path)).toEqual(['/api/auth/me', '/api/auth/csrf']);
    expect(fetchMock.mock.calls[1]?.[1].headers.get('X-Switchyard-CSRF-Request')).toBe('1');
    expect(getCsrfToken()).toBe('restored-token');
  });

  it('fetchSession maps 401 to UNAUTHORIZED', async () => {
    globalThis.fetch = vi
      .fn()
      .mockResolvedValue(
        new Response(JSON.stringify({ message: 'Unauthorized' }), { status: 401 }),
      ) as unknown as typeof fetch;

    await expect(fetchSession()).rejects.toMatchObject({
      code: 'UNAUTHORIZED',
      status: 401,
    });
  });

  it('maps network failure to NETWORK_ERROR', async () => {
    globalThis.fetch = vi
      .fn()
      .mockRejectedValue(new TypeError('Failed to fetch')) as unknown as typeof fetch;

    await expect(getUsageSummary()).rejects.toBeInstanceOf(ApiClientError);
    await expect(getUsageSummary()).rejects.toMatchObject({
      code: 'NETWORK_ERROR',
      status: 0,
    });
  });

  it('getObservabilityAggregates passes query params', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          from: '2026-12-01T00:00:00.000Z',
          to: '2026-12-02T00:00:00.000Z',
          bucket: 'hour',
          totalRequests: 0,
          completedRequests: 0,
          failedRequests: 0,
          inProgressRequests: 0,
          successRate: null,
          p50TtftMs: null,
          p95TtftMs: null,
          p50TotalLatencyMs: null,
          p95TotalLatencyMs: null,
          providerDistribution: [],
          modelDistribution: [],
          timeBuckets: [],
        }),
        { status: 200 },
      ),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const result = await getObservabilityAggregates({ bucket: 'hour' });
    expect(result.bucket).toBe('hour');
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/observability/aggregates?bucket=hour',
      expect.objectContaining({ method: 'GET', credentials: 'same-origin' }),
    );
  });
});
