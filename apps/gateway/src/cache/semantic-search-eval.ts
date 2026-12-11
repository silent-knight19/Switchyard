import type pg from 'pg';
import { withTenant } from '../db/tenant.js';
import { MAX_NEAREST_LIMIT, validateEmbedding } from './semantic-cache-repo.js';

export interface SemanticSearchPlanComparison {
  activeStrategy: 'exact_cosine';
  exactCosinePlan: string[];
  hnswPlan: string[];
}

const EXACT_COSINE_EXPLAIN_SQL = `EXPLAIN (ANALYZE, BUFFERS)
SELECT id, 1 - (embedding <=> $3::vector) AS similarity
FROM semantic_cache_entries
WHERE org_id = $1
  AND context_hash = $2
  AND expires_at > now()
ORDER BY embedding <=> $3::vector ASC
LIMIT $4`;

/**
 * Compares exact cosine scan vs HNSW-enabled query plans using EXPLAIN (ANALYZE, BUFFERS).
 * Exact cosine remains the active runtime query in SemanticCacheRepository.findNearest.
 */
export async function compareSemanticSearchPlans(
  pool: pg.Pool,
  orgId: string,
  contextHash: string,
  embedding: readonly number[],
  limit = 5,
): Promise<SemanticSearchPlanComparison> {
  const vectorLiteral = validateEmbedding(embedding);
  const clampedLimit = Math.max(1, Math.min(Math.trunc(limit), MAX_NEAREST_LIMIT));

  return withTenant(pool, orgId, async (client) => {
    await client.query('SET LOCAL enable_indexscan = off');
    const exactResult = await client.query<{ 'QUERY PLAN': string }>(EXACT_COSINE_EXPLAIN_SQL, [
      orgId,
      contextHash,
      vectorLiteral,
      clampedLimit,
    ]);

    await client.query('SET LOCAL enable_indexscan = on');
    const hnswResult = await client.query<{ 'QUERY PLAN': string }>(EXACT_COSINE_EXPLAIN_SQL, [
      orgId,
      contextHash,
      vectorLiteral,
      clampedLimit,
    ]);

    return {
      activeStrategy: 'exact_cosine',
      exactCosinePlan: exactResult.rows.map((row) => row['QUERY PLAN']),
      hnswPlan: hnswResult.rows.map((row) => row['QUERY PLAN']),
    };
  });
}
