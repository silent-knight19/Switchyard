import type pg from 'pg';
import { withTenant } from '../db/tenant.js';

export const EMBEDDING_DIMENSIONS = 384;
export const MAX_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const MAX_CANONICAL_RESPONSE_BYTES = 1024 * 1024;
export const DEFAULT_PRUNE_BATCH_SIZE = 500;
export const MAX_PRUNE_BATCH_SIZE = 5000;
export const MAX_NEAREST_LIMIT = 50;

export interface SemanticCacheEntry {
  id: string;
  orgId: string;
  contextHash: string;
  promptText: string;
  canonicalResponse: unknown;
  embeddingModel: string;
  cacheFormatVersion: number;
  createdAt: Date;
  expiresAt: Date;
}

export interface SemanticCacheMatch extends SemanticCacheEntry {
  similarity: number;
}

export interface InsertSemanticCacheEntryInput {
  orgId: string;
  contextHash: string;
  promptText: string;
  embedding: readonly number[];
  canonicalResponse: unknown;
  embeddingModel: string;
  cacheFormatVersion?: number;
  ttlMs?: number;
  expiresAt?: Date;
}

interface SemanticCacheRow {
  id: string;
  org_id: string;
  context_hash: string;
  prompt_text: string;
  canonical_response: unknown;
  embedding_model: string;
  cache_format_version: number;
  created_at: Date | string;
  expires_at: Date | string;
  similarity?: number | string;
}

export function validateEmbedding(embedding: readonly number[]): string {
  if (!Array.isArray(embedding) || embedding.length !== EMBEDDING_DIMENSIONS) {
    throw new Error(`Embedding must be a ${EMBEDDING_DIMENSIONS}-dimensional vector`);
  }
  for (let i = 0; i < embedding.length; i += 1) {
    const value = embedding[i];
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      throw new Error(`Embedding element at index ${i} must be a finite number`);
    }
  }
  return `[${embedding.join(',')}]`;
}

function mapRow(row: SemanticCacheRow): SemanticCacheEntry {
  return {
    id: row.id,
    orgId: row.org_id,
    contextHash: row.context_hash,
    promptText: row.prompt_text,
    canonicalResponse: row.canonical_response,
    embeddingModel: row.embedding_model,
    cacheFormatVersion: row.cache_format_version,
    createdAt: row.created_at instanceof Date ? row.created_at : new Date(row.created_at),
    expiresAt: row.expires_at instanceof Date ? row.expires_at : new Date(row.expires_at),
  };
}

function resolveExpiresAt(entry: InsertSemanticCacheEntryInput, nowMs: number): Date {
  if (entry.expiresAt !== undefined) {
    const ttl = entry.expiresAt.getTime() - nowMs;
    if (!Number.isFinite(ttl) || ttl <= 0 || ttl > MAX_CACHE_TTL_MS) {
      throw new Error(`Cache TTL must be between 1ms and ${MAX_CACHE_TTL_MS}ms (7 days)`);
    }
    return entry.expiresAt;
  }

  const ttlMs = entry.ttlMs ?? MAX_CACHE_TTL_MS;
  if (!Number.isFinite(ttlMs) || ttlMs <= 0 || ttlMs > MAX_CACHE_TTL_MS) {
    throw new Error(`Cache TTL must be between 1ms and ${MAX_CACHE_TTL_MS}ms (7 days)`);
  }
  return new Date(nowMs + ttlMs);
}

export class SemanticCacheRepository {
  constructor(private readonly pool: pg.Pool) {}

  async findNearest(
    orgId: string,
    contextHash: string,
    embedding: readonly number[],
    limit = 5,
    minSimilarity = 0.85,
  ): Promise<SemanticCacheMatch[]> {
    const vectorLiteral = validateEmbedding(embedding);
    if (!Number.isFinite(minSimilarity) || minSimilarity < -1 || minSimilarity > 1) {
      throw new Error('minSimilarity must be a finite number between -1 and 1');
    }
    const clampedLimit = Math.max(1, Math.min(Math.trunc(limit), MAX_NEAREST_LIMIT));

    return withTenant(this.pool, orgId, async (client) => {
      const result = await client.query<SemanticCacheRow>(
        `SELECT id, org_id, context_hash, prompt_text, canonical_response,
                embedding_model, cache_format_version, created_at, expires_at,
                1 - (embedding <=> $3::vector) AS similarity
         FROM semantic_cache_entries
         WHERE org_id = $1
           AND context_hash = $2
           AND expires_at > now()
           AND (1 - (embedding <=> $3::vector)) >= $4
         ORDER BY embedding <=> $3::vector ASC
         LIMIT $5`,
        [orgId, contextHash, vectorLiteral, minSimilarity, clampedLimit],
      );

      return result.rows.map((row) => ({
        ...mapRow(row),
        similarity: Number(row.similarity ?? 0),
      }));
    });
  }

  async insert(entry: InsertSemanticCacheEntryInput): Promise<SemanticCacheEntry> {
    const vectorLiteral = validateEmbedding(entry.embedding);

    const serialized = JSON.stringify(entry.canonicalResponse);
    if (serialized === undefined) {
      throw new Error('canonicalResponse must be JSON-serializable');
    }
    if (Buffer.byteLength(serialized, 'utf8') > MAX_CANONICAL_RESPONSE_BYTES) {
      throw new Error(
        `canonicalResponse exceeds maximum size of ${MAX_CANONICAL_RESPONSE_BYTES} bytes`,
      );
    }

    const expiresAt = resolveExpiresAt(entry, Date.now());
    const cacheFormatVersion = entry.cacheFormatVersion ?? 1;

    return withTenant(this.pool, entry.orgId, async (client) => {
      const result = await client.query<SemanticCacheRow>(
        `INSERT INTO semantic_cache_entries (
           org_id, context_hash, prompt_text, embedding, canonical_response,
           embedding_model, cache_format_version, expires_at
         )
         VALUES ($1, $2, $3, $4::vector, $5::jsonb, $6, $7, $8)
         RETURNING id, org_id, context_hash, prompt_text, canonical_response,
                   embedding_model, cache_format_version, created_at, expires_at`,
        [
          entry.orgId,
          entry.contextHash,
          entry.promptText,
          vectorLiteral,
          serialized,
          entry.embeddingModel,
          cacheFormatVersion,
          expiresAt,
        ],
      );
      return mapRow(result.rows[0]!);
    });
  }

  async pruneExpired(
    orgId: string,
    batchSize = DEFAULT_PRUNE_BATCH_SIZE,
    now = new Date(),
  ): Promise<number> {
    const clamped = Math.max(1, Math.min(Math.trunc(batchSize), MAX_PRUNE_BATCH_SIZE));

    return withTenant(this.pool, orgId, async (client) => {
      const result = await client.query(
        `DELETE FROM semantic_cache_entries
         WHERE id IN (
           SELECT id
           FROM semantic_cache_entries
           WHERE org_id = $1
             AND expires_at <= $3
           ORDER BY expires_at ASC, id ASC
           LIMIT $2
         )`,
        [orgId, clamped, now.toISOString()],
      );
      return result.rowCount ?? 0;
    });
  }
}
