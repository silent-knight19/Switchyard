import type pg from 'pg';
import type pino from 'pino';
import { withTenant } from '../db/tenant.js';
import { ExactCacheRepository } from '../cache/exact-cache-repo.js';
import { SemanticCacheRepository } from '../cache/semantic-cache-repo.js';

export const DEFAULT_TRACE_RETENTION_DAYS = 7;
export const DEFAULT_RETENTION_BATCH_SIZE = 500;
export const DEFAULT_MAX_ORGS_PER_RUN = 100;
export const DEFAULT_MAX_BATCHES_PER_ORG = 10;

export interface TraceRetentionOptions {
  pool: pg.Pool;
  orgIds?: string[];
  logger?: pino.Logger;
  now?: Date;
  batchSize?: number;
  maxOrgsPerRun?: number;
  maxBatchesPerOrg?: number;
}

export interface TraceRetentionMetrics {
  orgsProcessed: number;
  deletedCount: number;
  exactCacheDeletedCount: number;
  semanticCacheDeletedCount: number;
  batchesExecuted: number;
}

export async function runTraceRetentionSweep(
  options: TraceRetentionOptions,
): Promise<TraceRetentionMetrics> {
  const now = options.now ?? new Date();
  const batchSize = Math.max(1, Math.min(options.batchSize ?? DEFAULT_RETENTION_BATCH_SIZE, 5000));
  const maxOrgsPerRun = Math.max(
    1,
    Math.min(options.maxOrgsPerRun ?? DEFAULT_MAX_ORGS_PER_RUN, 100),
  );
  const maxBatchesPerOrg = Math.max(
    1,
    Math.min(options.maxBatchesPerOrg ?? DEFAULT_MAX_BATCHES_PER_ORG, 100),
  );

  // Restricted organization enumeration: only org IDs, no credentials or secrets
  const orgIds =
    options.orgIds !== undefined
      ? options.orgIds.slice(0, maxOrgsPerRun)
      : (
          await options.pool.query<{ org_id: string }>(
            'SELECT org_id FROM app_private.list_active_org_ids($1, $2)',
            [null, maxOrgsPerRun],
          )
        ).rows.map((r) => r.org_id);

  const exactCacheRepo = new ExactCacheRepository(options.pool);
  const semanticCacheRepo = new SemanticCacheRepository(options.pool);
  let orgsProcessed = 0;
  let deletedCount = 0;
  let exactCacheDeletedCount = 0;
  let semanticCacheDeletedCount = 0;
  let batchesExecuted = 0;

  for (const orgId of orgIds) {
    orgsProcessed += 1;

    await withTenant(options.pool, orgId, async (client) => {
      for (let batch = 0; batch < maxBatchesPerOrg; batch += 1) {
        const delResult = await client.query<{ request_id: string }>(
          `DELETE FROM trace_payloads
           WHERE ctid IN (
             SELECT ctid
             FROM trace_payloads
             WHERE org_id = $1 AND expires_at <= $2
             ORDER BY expires_at ASC
             LIMIT $3
           )
           RETURNING request_id`,
          [orgId, now.toISOString(), batchSize],
        );

        batchesExecuted += 1;
        const count = delResult.rowCount ?? delResult.rows.length;
        deletedCount += count;

        if (count < batchSize) {
          break;
        }
      }
    });

    for (let batch = 0; batch < maxBatchesPerOrg; batch += 1) {
      const count = await exactCacheRepo.pruneExpired(orgId, batchSize, now);
      batchesExecuted += 1;
      exactCacheDeletedCount += count;

      if (count < batchSize) {
        break;
      }
    }

    for (let batch = 0; batch < maxBatchesPerOrg; batch += 1) {
      const count = await semanticCacheRepo.pruneExpired(orgId, batchSize, now);
      batchesExecuted += 1;
      semanticCacheDeletedCount += count;

      if (count < batchSize) {
        break;
      }
    }
  }

  options.logger?.info(
    {
      orgsProcessed,
      deletedCount,
      exactCacheDeletedCount,
      semanticCacheDeletedCount,
      batchesExecuted,
      cutoff: now.toISOString(),
    },
    'Trace retention sweep completed',
  );

  return {
    orgsProcessed,
    deletedCount,
    exactCacheDeletedCount,
    semanticCacheDeletedCount,
    batchesExecuted,
  };
}
