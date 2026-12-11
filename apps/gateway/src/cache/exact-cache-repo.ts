import type pg from 'pg';
import { withTenant } from '../db/tenant.js';

export const MAX_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const MAX_CANONICAL_RESPONSE_BYTES = 1024 * 1024;
export const DEFAULT_MAX_TENANT_CACHE_ENTRIES = 10_000;
export const DEFAULT_MAX_TENANT_CACHE_BYTES = 64 * 1024 * 1024;
export const DEFAULT_PRUNE_BATCH_SIZE = 500;
export const MAX_PRUNE_BATCH_SIZE = 5000;

export interface ExactCacheStorageLimits {
  readonly maxEntriesPerOrg?: number;
  readonly maxBytesPerOrg?: number;
}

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
  private readonly maxEntriesPerOrg: number;
  private readonly maxBytesPerOrg: number;

  constructor(
    private readonly pool: pg.Pool,
    limits: ExactCacheStorageLimits = {},
  ) {
    const maxEntries = limits.maxEntriesPerOrg ?? DEFAULT_MAX_TENANT_CACHE_ENTRIES;
    const maxBytes = limits.maxBytesPerOrg ?? DEFAULT_MAX_TENANT_CACHE_BYTES;
    if (!Number.isInteger(maxEntries) || maxEntries <= 0) {
      throw new Error('maxEntriesPerOrg must be a positive integer');
    }
    if (!Number.isInteger(maxBytes) || maxBytes <= 0) {
      throw new Error('maxBytesPerOrg must be a positive integer');
    }
    this.maxEntriesPerOrg = maxEntries;
    this.maxBytesPerOrg = maxBytes;
  }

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
    const entryBytes = Buffer.byteLength(serialized, 'utf8');
    if (entryBytes > MAX_CANONICAL_RESPONSE_BYTES) {
      throw new Error(
        `canonicalResponse exceeds maximum size of ${MAX_CANONICAL_RESPONSE_BYTES} bytes`,
      );
    }
    if (entryBytes > this.maxBytesPerOrg) {
      throw new Error(
        `canonicalResponse (${entryBytes} bytes) exceeds tenant cache budget of ${this.maxBytesPerOrg} bytes`,
      );
    }

    const expiresAt = resolveExpiresAt(entry, Date.now());
    const cacheFormatVersion = entry.cacheFormatVersion ?? 1;

    return withTenant(this.pool, entry.orgId, async (client) => {
      // Reclaim expired rows first, then evict oldest entries if tenant storage bounds would be exceeded.
      await client.query(
        `DELETE FROM exact_cache_entries
         WHERE ctid IN (
           SELECT ctid
           FROM exact_cache_entries
           WHERE org_id = $1 AND expires_at <= now()
           ORDER BY expires_at ASC
           LIMIT $2
         )`,
        [entry.orgId, DEFAULT_PRUNE_BATCH_SIZE],
      );

      const usageRes = await client.query<{ cnt: number; total_bytes: string }>(
        `SELECT COUNT(*)::int AS cnt,
                COALESCE(SUM(octet_length(canonical_response::text)), 0)::bigint::text AS total_bytes
         FROM exact_cache_entries
         WHERE org_id = $1
           AND NOT (request_hmac = $2 AND cache_format_version = $3)`,
        [entry.orgId, entry.requestHmac, cacheFormatVersion],
      );
      const currentCount = usageRes.rows[0]?.cnt ?? 0;
      const currentBytes = Number(usageRes.rows[0]?.total_bytes ?? '0');

      if (
        currentCount >= this.maxEntriesPerOrg ||
        currentBytes + entryBytes > this.maxBytesPerOrg
      ) {
        const candidatesRes = await client.query<{ id: string; bytes: string }>(
          `SELECT id, octet_length(canonical_response::text)::bigint::text AS bytes
           FROM exact_cache_entries
           WHERE org_id = $1
             AND NOT (request_hmac = $2 AND cache_format_version = $3)
           ORDER BY created_at ASC, id ASC
           LIMIT $4`,
          [entry.orgId, entry.requestHmac, cacheFormatVersion, DEFAULT_PRUNE_BATCH_SIZE],
        );

        const toDelete: string[] = [];
        let remainingCount = currentCount;
        let remainingBytes = currentBytes;
        for (const row of candidatesRes.rows) {
          if (
            remainingCount < this.maxEntriesPerOrg &&
            remainingBytes + entryBytes <= this.maxBytesPerOrg
          ) {
            break;
          }
          toDelete.push(row.id);
          remainingCount -= 1;
          remainingBytes -= Number(row.bytes);
        }

        if (toDelete.length > 0) {
          await client.query(
            `DELETE FROM exact_cache_entries
             WHERE org_id = $1 AND id = ANY($2::uuid[])`,
            [entry.orgId, toDelete],
          );
        }
      }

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
