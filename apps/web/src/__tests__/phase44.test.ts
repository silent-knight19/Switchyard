import { afterEach, describe, expect, it, vi } from 'vitest';
import { formatPayloadStatusLabel, formatSafePayloadText } from '../components/TracesExplorerPanel';
import { getRequestDetail, getRequestPayload, listTraces } from '../lib/api-client';
import type { RequestPayloadResult } from '../lib/types';

describe('Phase 4.4: Trace Explorer & Protected Payload', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it('listTraces passes filters and keyset cursor', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ items: [], nextCursor: null, hasMore: false }), {
        status: 200,
      }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const res = await listTraces({
      status: 'completed',
      provider: 'openai',
      model: 'gpt-4o',
      cursor: 'cur_123',
      limit: 25,
    });
    expect(res.items).toEqual([]);
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/observability/traces?status=completed&provider=openai&model=gpt-4o&cursor=cur_123&limit=25',
      expect.objectContaining({ method: 'GET', credentials: 'same-origin' }),
    );
  });

  it('getRequestDetail and getRequestPayload call expected endpoints', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ requestId: 'req-1', attempts: [] }), { status: 200 }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            requestId: 'req-1',
            orgId: 'org-1',
            status: 'available',
            piiRedactionApplied: true,
            piiRedactedCount: 2,
            truncated: false,
            expiresAt: null,
            requestBody: { model: 'gpt-4o' },
            responseText: 'hello',
          }),
          { status: 200 },
        ),
      );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const detail = await getRequestDetail('req-1');
    expect(detail.requestId).toBe('req-1');

    const payload = await getRequestPayload('req-1');
    expect(payload.status).toBe('available');
    expect(payload.piiRedactionApplied).toBe(true);
  });

  it('formats payload status labels and safe payload text', () => {
    const base: RequestPayloadResult = {
      requestId: 'r-1',
      orgId: 'o-1',
      status: 'available',
      piiRedactionApplied: false,
      piiRedactedCount: 0,
      truncated: false,
      expiresAt: null,
      requestBody: null,
      responseText: null,
    };

    expect(formatPayloadStatusLabel({ ...base, status: 'available' })).toBe('Available');
    expect(formatPayloadStatusLabel({ ...base, status: 'truncated' })).toBe('Truncated');
    expect(formatPayloadStatusLabel({ ...base, status: 'omitted_by_policy' })).toBe(
      'Omitted by policy',
    );
    expect(formatPayloadStatusLabel({ ...base, status: 'expired' })).toBe('Expired (retention)');
    expect(formatPayloadStatusLabel({ ...base, status: 'unavailable' })).toBe('Unavailable');

    expect(formatSafePayloadText(null)).toBe('');
    expect(formatSafePayloadText('<script>alert(1)</script>')).toBe('<script>alert(1)</script>');
    expect(formatSafePayloadText({ a: 1 })).toContain('"a": 1');
  });
});
