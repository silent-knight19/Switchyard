import type pg from 'pg';
import { withTenant } from '../db/tenant.js';

export const MAX_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const MAX_CANONICAL_RESPONSE_BYTES = 1024 * 1024;
export const DEFAULT_PRUNE_BATCH_SIZE = 500;
export const MAX_PRUNE_BATCH_SIZE = 5000;

export interface ExactCacheEntry {
  id: string;
  orgId: string;
  requestHmac: string;
  provider: string;
  model: string;
  contextVersion: string;
  canonicalResponse: unknown;
  cacheFormatVersion: number;
  createdAt: Date;
  expiresAt: Date;
}

export interface UpsertExactCacheEntryInput {
  orgId: string;
  requestHmac: string;
  provider: string;
  model: string;
  contextVersion: string;
  canonicalResponse: unknown;
  cacheFormatVersion?: number;
  ttlMs?: number;
  expiresAt?: Date;
}

interface ExactCacheRow {
  id: string;
  org_id: string;
  request_hmac: string;
  provider: string;
  model: string;
  context_version: string;
  canonical_response: unknown;
  cache_format_version: number;
  created_at: Date | string;
  expires_at: Date | string;
}

function mapRow(row: ExactCacheRow): ExactCacheEntry {
  return {
    id: row.id,
    orgId: row.org_id,
    requestHmac: row.request_hmac,
    provider: row.provider,
    model: row.model,
    contextVersion: row.context_version,
    canonicalResponse: row.canonical_response,
    cacheFormatVersion: row.cache_format_version,
    createdAt: row.created_at instanceof Date ? row.created_at : new Date(row.created_at),
    expiresAt: row.expires_at instanceof Date ? row.expires_at : new Date(row.expires_at),
  };
}

function resolveExpiresAt(entry: UpsertExactCacheEntryInput, nowMs: number): Date {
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

export class ExactCacheRepository {
  constructor(private readonly pool: pg.Pool) {}

  async lookup(
    orgId: string,
    requestHmac: string,
    cacheFormatVersion = 1,
  ): Promise<ExactCacheEntry | null> {
    return withTenant(this.pool, orgId, async (client) => {
      const result = await client.query<ExactCacheRow>(
        `SELECT id, org_id, request_hmac, provider, model, context_version,
                canonical_response, cache_format_version, created_at, expires_at
         FROM exact_cache_entries
         WHERE org_id = $1
           AND request_hmac = $2
           AND cache_format_version = $3
           AND expires_at > now()
         LIMIT 1`,
        [orgId, requestHmac, cacheFormatVersion],
      );
      const row = result.rows[0];
      return row ? mapRow(row) : null;
    });
  }

  async upsert(entry: UpsertExactCacheEntryInput): Promise<ExactCacheEntry> {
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
      const result = await client.query<ExactCacheRow>(
        `INSERT INTO exact_cache_entries (
           org_id, request_hmac, provider, model, context_version,
           canonical_response, cache_format_version, expires_at
         )
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
         ON CONFLICT (org_id, request_hmac, cache_format_version)
         DO UPDATE SET
           provider = EXCLUDED.provider,
           model = EXCLUDED.model,
           context_version = EXCLUDED.context_version,
           canonical_response = EXCLUDED.canonical_response,
           expires_at = EXCLUDED.expires_at,
           created_at = now()
         RETURNING id, org_id, request_hmac, provider, model, context_version,
                   canonical_response, cache_format_version, created_at, expires_at`,
        [
          entry.orgId,
          entry.requestHmac,
          entry.provider,
          entry.model,
          entry.contextVersion,
          serialized,
          cacheFormatVersion,
          expiresAt.toISOString(),
        ],
      );
      const row = result.rows[0];
      if (!row) {
        throw new Error('ExactCacheRepository.upsert did not return a row');
      }
      return mapRow(row);
    });
  }

  async pruneExpired(
    orgId: string,
    batchSize = DEFAULT_PRUNE_BATCH_SIZE,
    now = new Date(),
  ): Promise<number> {
    const boundedBatchSize = Math.max(1, Math.min(batchSize, MAX_PRUNE_BATCH_SIZE));
    return withTenant(this.pool, orgId, async (client) => {
      const result = await client.query<{ id: string }>(
        `DELETE FROM exact_cache_entries
         WHERE ctid IN (
           SELECT ctid
           FROM exact_cache_entries
           WHERE org_id = $1 AND expires_at <= $2
           ORDER BY expires_at ASC
           LIMIT $3
         )
         RETURNING id`,
        [orgId, now.toISOString(), boundedBatchSize],
      );
      return result.rowCount ?? result.rows.length;
    });
  }
}
