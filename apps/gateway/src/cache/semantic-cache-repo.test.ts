import { beforeEach, describe, expect, it, vi } from 'vitest';
import type pg from 'pg';
import {
  EMBEDDING_DIMENSIONS,
  MAX_CACHE_TTL_MS,
  MAX_CANONICAL_RESPONSE_BYTES,
  MAX_NEAREST_LIMIT,
  MAX_PRUNE_BATCH_SIZE,
  SemanticCacheRepository,
} from './semantic-cache-repo.js';
import { compareSemanticSearchPlans } from './semantic-search-eval.js';

vi.mock('../db/tenant.js', () => ({
  withTenant: vi.fn(),
}));

import { withTenant } from '../db/tenant.js';

const mockWithTenant = vi.mocked(withTenant);

function makeMockPool(): pg.Pool {
  return {} as pg.Pool;
}

function makeEmbedding(fill = 0.1): number[] {
  return Array.from({ length: EMBEDDING_DIMENSIONS }, () => fill);
}

describe('SemanticCacheRepository', () => {
  const orgId = '00000000-0000-0000-0000-000000000001';
  let repo: SemanticCacheRepository;
  let mockQuery: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    vi.clearAllMocks();
    repo = new SemanticCacheRepository(makeMockPool());
    mockQuery = vi.fn();
    mockWithTenant.mockImplementation(async (_pool, _orgId, fn) => {
      return fn({ query: mockQuery } as unknown as pg.PoolClient);
    });
  });

  describe('findNearest', () => {
    it('rejects embeddings that are not 384-dimensional', async () => {
      await expect(repo.findNearest(orgId, 'ctx-1', [0.1, 0.2])).rejects.toThrow(/384-dimensional/);
      expect(mockWithTenant).not.toHaveBeenCalled();
    });

    it('rejects embeddings containing NaN or Infinity', async () => {
      const bad = makeEmbedding();
      bad[42] = Number.NaN;
      await expect(repo.findNearest(orgId, 'ctx-1', bad)).rejects.toThrow(/finite number/);

      bad[42] = Number.POSITIVE_INFINITY;
      await expect(repo.findNearest(orgId, 'ctx-1', bad)).rejects.toThrow(/finite number/);
      expect(mockWithTenant).not.toHaveBeenCalled();
    });

    it('queries with exact cosine similarity and maps matches', async () => {
      const now = new Date('2026-12-11T00:00:00.000Z');
      const expires = new Date('2026-12-12T00:00:00.000Z');
      mockQuery.mockResolvedValueOnce({
        rows: [
          {
            id: 'entry-1',
            org_id: orgId,
            context_hash: 'ctx-1',
            prompt_text: 'hello',
            canonical_response: { text: 'world' },
            embedding_model: 'bge-small-en-v1.5',
            cache_format_version: 1,
            created_at: now.toISOString(),
            expires_at: expires.toISOString(),
            similarity: '0.95',
          },
        ],
      });

      const matches = await repo.findNearest(orgId, 'ctx-1', makeEmbedding(0.25), 999, 0.85);

      expect(mockWithTenant).toHaveBeenCalledWith(expect.anything(), orgId, expect.any(Function));
      const [sql, params] = mockQuery.mock.calls[0] ?? [];
      expect(sql).toContain('embedding <=> $3::vector');
      expect(sql).toContain('expires_at > now()');
      expect(params?.[0]).toBe(orgId);
      expect(params?.[1]).toBe('ctx-1');
      expect(params?.[3]).toBe(0.85);
      expect(params?.[4]).toBe(MAX_NEAREST_LIMIT);
      expect(matches).toEqual([
        {
          id: 'entry-1',
          orgId,
          contextHash: 'ctx-1',
          promptText: 'hello',
          canonicalResponse: { text: 'world' },
          embeddingModel: 'bge-small-en-v1.5',
          cacheFormatVersion: 1,
          createdAt: now,
          expiresAt: expires,
          similarity: 0.95,
        },
      ]);
    });
  });

  describe('insert', () => {
    it('rejects invalid embeddings before SQL', async () => {
      await expect(
        repo.insert({
          orgId,
          contextHash: 'ctx-1',
          promptText: 'hello',
          embedding: [1, 2, 3],
          canonicalResponse: { ok: true },
          embeddingModel: 'bge-small-en-v1.5',
        }),
      ).rejects.toThrow(/384-dimensional/);
      expect(mockWithTenant).not.toHaveBeenCalled();
    });

    it('rejects payloads exceeding MAX_CANONICAL_RESPONSE_BYTES', async () => {
      const oversized = 'x'.repeat(MAX_CANONICAL_RESPONSE_BYTES + 1);
      await expect(
        repo.insert({
          orgId,
          contextHash: 'ctx-1',
          promptText: 'hello',
          embedding: makeEmbedding(),
          canonicalResponse: { text: oversized },
          embeddingModel: 'bge-small-en-v1.5',
        }),
      ).rejects.toThrow(/exceeds maximum size/);
      expect(mockWithTenant).not.toHaveBeenCalled();
    });

    it('rejects TTL exceeding 7 days or <= 0', async () => {
      await expect(
        repo.insert({
          orgId,
          contextHash: 'ctx-1',
          promptText: 'hello',
          embedding: makeEmbedding(),
          canonicalResponse: { ok: true },
          embeddingModel: 'bge-small-en-v1.5',
          ttlMs: MAX_CACHE_TTL_MS + 1,
        }),
      ).rejects.toThrow(/Cache TTL/);
      expect(mockWithTenant).not.toHaveBeenCalled();
    });

    it('inserts entry via withTenant and returns mapped SemanticCacheEntry', async () => {
      const now = new Date('2026-12-11T00:00:00.000Z');
      const expires = new Date('2026-12-12T00:00:00.000Z');
      mockQuery.mockResolvedValueOnce({
        rows: [
          {
            id: 'entry-2',
            org_id: orgId,
            context_hash: 'ctx-1',
            prompt_text: 'hello',
            canonical_response: { ok: true },
            embedding_model: 'bge-small-en-v1.5',
            cache_format_version: 1,
            created_at: now.toISOString(),
            expires_at: expires.toISOString(),
          },
        ],
      });

      const entry = await repo.insert({
        orgId,
        contextHash: 'ctx-1',
        promptText: 'hello',
        embedding: makeEmbedding(0.5),
        canonicalResponse: { ok: true },
        embeddingModel: 'bge-small-en-v1.5',
        ttlMs: 60_000,
      });

      expect(mockWithTenant).toHaveBeenCalledWith(expect.anything(), orgId, expect.any(Function));
      const [sql] = mockQuery.mock.calls[0] ?? [];
      expect(sql).toContain('INSERT INTO semantic_cache_entries');
      expect(entry.id).toBe('entry-2');
      expect(entry.embeddingModel).toBe('bge-small-en-v1.5');
    });
  });

  describe('pruneExpired', () => {
    it('clamps batchSize and deletes expired rows for tenant', async () => {
      mockQuery.mockResolvedValueOnce({ rowCount: 42 });

      const now = new Date('2026-12-11T00:00:00.000Z');
      const deleted = await repo.pruneExpired(orgId, MAX_PRUNE_BATCH_SIZE + 500, now);

      expect(deleted).toBe(42);
      expect(mockWithTenant).toHaveBeenCalledWith(expect.anything(), orgId, expect.any(Function));
      const [sql, params] = mockQuery.mock.calls[0] ?? [];
      expect(sql).toContain('DELETE FROM semantic_cache_entries');
      expect(sql).toContain('expires_at <= $3');
      expect(params).toEqual([orgId, MAX_PRUNE_BATCH_SIZE, now.toISOString()]);
    });
  });

  describe('compareSemanticSearchPlans', () => {
    it('runs EXPLAIN (ANALYZE, BUFFERS) for exact cosine vs HNSW and keeps exact_cosine active', async () => {
      mockQuery
        .mockResolvedValueOnce({ rows: [] }) // SET LOCAL enable_indexscan = off
        .mockResolvedValueOnce({ rows: [{ 'QUERY PLAN': 'Seq Scan on semantic_cache_entries' }] })
        .mockResolvedValueOnce({ rows: [] }) // SET LOCAL enable_indexscan = on
        .mockResolvedValueOnce({ rows: [{ 'QUERY PLAN': 'Index Scan using hnsw_idx' }] });

      const result = await compareSemanticSearchPlans(
        makeMockPool(),
        orgId,
        'ctx-1',
        makeEmbedding(0.1),
        5,
      );

      expect(result).toEqual({
        activeStrategy: 'exact_cosine',
        exactCosinePlan: ['Seq Scan on semantic_cache_entries'],
        hnswPlan: ['Index Scan using hnsw_idx'],
      });
    });
  });
});
