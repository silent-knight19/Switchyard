import { describe, expect, it, vi, beforeEach } from 'vitest';
import type pg from 'pg';
import {
  ExactCacheRepository,
  MAX_CACHE_TTL_MS,
  MAX_CANONICAL_RESPONSE_BYTES,
  MAX_PRUNE_BATCH_SIZE,
} from './exact-cache-repo.js';

vi.mock('../db/tenant.js', () => ({
  withTenant: vi.fn(),
}));

import { withTenant } from '../db/tenant.js';

const mockWithTenant = vi.mocked(withTenant);

function makeMockPool(): pg.Pool {
  return {} as pg.Pool;
}

describe('ExactCacheRepository', () => {
  const orgId = '00000000-0000-0000-0000-000000000001';
  let repo: ExactCacheRepository;
  let mockQuery: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    vi.clearAllMocks();
    repo = new ExactCacheRepository(makeMockPool());
    mockQuery = vi.fn();
    mockWithTenant.mockImplementation(async (_pool, _orgId, fn) => {
      return fn({ query: mockQuery } as unknown as pg.PoolClient);
    });
  });

  describe('lookup', () => {
    it('returns null when no active entry is found', async () => {
      mockQuery.mockResolvedValueOnce({ rows: [] });

      const result = await repo.lookup(orgId, 'hmac-abc', 1);

      expect(result).toBeNull();
      expect(mockWithTenant).toHaveBeenCalledWith(expect.anything(), orgId, expect.any(Function));
      const [sql, params] = mockQuery.mock.calls[0] ?? [];
      expect(sql).toContain('expires_at > now()');
      expect(params).toEqual([orgId, 'hmac-abc', 1]);
    });

    it('returns mapped ExactCacheEntry when found', async () => {
      const now = new Date('2026-12-11T00:00:00.000Z');
      const expires = new Date('2026-12-12T00:00:00.000Z');
      mockQuery.mockResolvedValueOnce({
        rows: [
          {
            id: 'entry-1',
            org_id: orgId,
            request_hmac: 'hmac-abc',
            provider: 'openai',
            model: 'gpt-4o',
            context_version: 'v1',
            canonical_response: { id: 'resp-1' },
            cache_format_version: 1,
            created_at: now.toISOString(),
            expires_at: expires.toISOString(),
          },
        ],
      });

      const result = await repo.lookup(orgId, 'hmac-abc');

      expect(result).toEqual({
        id: 'entry-1',
        orgId,
        requestHmac: 'hmac-abc',
        provider: 'openai',
        model: 'gpt-4o',
        contextVersion: 'v1',
        canonicalResponse: { id: 'resp-1' },
        cacheFormatVersion: 1,
        createdAt: now,
        expiresAt: expires,
      });
    });
  });

  describe('upsert', () => {
    it('rejects payloads exceeding MAX_CANONICAL_RESPONSE_BYTES', async () => {
      const oversized = 'x'.repeat(MAX_CANONICAL_RESPONSE_BYTES + 1);
      await expect(
        repo.upsert({
          orgId,
          requestHmac: 'hmac-1',
          provider: 'openai',
          model: 'gpt-4o',
          contextVersion: 'v1',
          canonicalResponse: { text: oversized },
        }),
      ).rejects.toThrow(/exceeds maximum size/);
      expect(mockWithTenant).not.toHaveBeenCalled();
    });

    it('rejects TTL exceeding 7 days or <= 0', async () => {
      await expect(
        repo.upsert({
          orgId,
          requestHmac: 'hmac-1',
          provider: 'openai',
          model: 'gpt-4o',
          contextVersion: 'v1',
          canonicalResponse: { ok: true },
          ttlMs: MAX_CACHE_TTL_MS + 1,
        }),
      ).rejects.toThrow(/7 days/);

      await expect(
        repo.upsert({
          orgId,
          requestHmac: 'hmac-1',
          provider: 'openai',
          model: 'gpt-4o',
          contextVersion: 'v1',
          canonicalResponse: { ok: true },
          ttlMs: 0,
        }),
      ).rejects.toThrow(/7 days/);

      expect(mockWithTenant).not.toHaveBeenCalled();
    });

    it('upserts with ON CONFLICT and returns mapped entry', async () => {
      const now = new Date('2026-12-11T00:00:00.000Z');
      const expires = new Date(Date.now() + 60_000);
      mockQuery.mockResolvedValueOnce({
        rows: [
          {
            id: 'entry-2',
            org_id: orgId,
            request_hmac: 'hmac-2',
            provider: 'anthropic',
            model: 'claude-3-5-sonnet',
            context_version: 'v2',
            canonical_response: { content: 'hello' },
            cache_format_version: 1,
            created_at: now,
            expires_at: expires,
          },
        ],
      });

      const result = await repo.upsert({
        orgId,
        requestHmac: 'hmac-2',
        provider: 'anthropic',
        model: 'claude-3-5-sonnet',
        contextVersion: 'v2',
        canonicalResponse: { content: 'hello' },
        ttlMs: 60_000,
      });

      expect(result.id).toBe('entry-2');
      expect(result.provider).toBe('anthropic');
      const [sql] = mockQuery.mock.calls[0] ?? [];
      expect(sql).toContain('ON CONFLICT (org_id, request_hmac, cache_format_version)');
    });
  });

  describe('pruneExpired', () => {
    it('clamps batchSize and deletes expired rows for tenant', async () => {
      mockQuery.mockResolvedValueOnce({
        rowCount: 3,
        rows: [{ id: '1' }, { id: '2' }, { id: '3' }],
      });
      const cutoff = new Date('2026-12-11T00:00:00.000Z');

      const deleted = await repo.pruneExpired(orgId, 99_999, cutoff);

      expect(deleted).toBe(3);
      const [sql, params] = mockQuery.mock.calls[0] ?? [];
      expect(sql).toContain('DELETE FROM exact_cache_entries');
      expect(params).toEqual([orgId, cutoff.toISOString(), MAX_PRUNE_BATCH_SIZE]);
    });
  });
});
