import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import { ExactCacheRepository } from '../cache/exact-cache-repo.js';
import { SemanticCacheRepository } from '../cache/semantic-cache-repo.js';
import { runTraceRetentionSweep } from './trace-retention.js';
import { ObservabilityService } from '../services/observability.js';
import { runMigrations } from '../db/migrate.js';
import {
  bootstrapDatabase,
  createDisposableDatabase,
  createRolePasswords,
  roleConnectionString,
  startDisposableCluster,
  type DisposableCluster,
  type DisposableDatabase,
} from '../db/test/disposable-pg.js';

const ORG_A = '11111111-1111-4111-8111-111111111111';
const VK_STORE = '66666666-6666-4666-8666-666666666661';
const VK_NO_STORE = '66666666-6666-4666-8666-666666666662';
const GATEWAY_INSTANCE_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

const REQ_EXPIRED = '00000000-0000-4000-8000-000000000001';
const REQ_ACTIVE = '00000000-0000-4000-8000-000000000002';
const REQ_OMITTED = '00000000-0000-4000-8000-000000000003';
const ATT_EXPIRED = '10000000-0000-4000-8000-000000000001';

describe('SW-4.4.3 & SW-4.4.2: trace retention worker & server-side payload access', () => {
  let cluster: DisposableCluster;
  let db: DisposableDatabase;
  let appPool: pg.Pool;
  let ownerPool: pg.Pool;
  let workerPool: pg.Pool;
  let service: ObservabilityService;

  beforeAll(async () => {
    cluster = await startDisposableCluster();
    const passwords = createRolePasswords();
    db = await createDisposableDatabase(cluster, 'trace_retention_test');
    await bootstrapDatabase(db, passwords);

    const migrator = new pg.Pool({
      connectionString: roleConnectionString(
        db.url,
        'gateway_migrator',
        passwords.gateway_migrator,
      ),
    });
    try {
      await runMigrations(migrator);
    } finally {
      await migrator.end();
    }

    ownerPool = new pg.Pool({ connectionString: db.url });
    appPool = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_app', passwords.gateway_app),
    });
    workerPool = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_worker', passwords.gateway_worker),
    });
    service = new ObservabilityService({ pool: appPool });

    await ownerPool.query(
      `INSERT INTO organizations (id, name, monthly_budget_microdollars, kek_version, wrapped_dek, dek_iv, dek_auth_tag)
       VALUES ($1, 'Org A', 5000000, 1, '\\x01', '\\x02', '\\x03')`,
      [ORG_A],
    );

    await ownerPool.query(
      `INSERT INTO virtual_keys (id, org_id, name, key_prefix, key_hash, allowed_models, rpm_limit, tpm_limit, concurrent_stream_limit, store_payloads)
       VALUES
         ($1, $3, 'Store Key', 'sy_s1', '\\x0101', ARRAY['gpt-4o'], 60, 100000, 5, TRUE),
         ($2, $3, 'NoStore Key', 'sy_n1', '\\x0202', ARRAY['gpt-4o'], 60, 100000, 5, FALSE)`,
      [VK_STORE, VK_NO_STORE, ORG_A],
    );

    const oldDate = '2026-12-01T00:00:00.000Z';
    const recentDate = '2026-12-10T00:00:00.000Z';

    await ownerPool.query(
      `INSERT INTO gateway_requests (
         request_id, org_id, virtual_key_id, gateway_instance_id, gateway_epoch,
         requested_model, billing_period, status, final_provider, final_model,
         attempt_count, cache_status, http_status, pii_redacted_count,
         admitted_at, deadline_at, created_at, finalized_at
       ) VALUES
         ($1, $4, $5, $7, 1, 'gpt-4o', '2026-12', 'completed', 'openai', 'gpt-4o', 1, 'miss', 200, 2, $8, $8, $8, $8),
         ($2, $4, $5, $7, 1, 'gpt-4o', '2026-12', 'completed', 'openai', 'gpt-4o', 0, 'miss', 200, 0, $9, $9, $9, $9),
         ($3, $4, $6, $7, 1, 'gpt-4o', '2026-12', 'completed', 'openai', 'gpt-4o', 0, 'miss', 200, 0, $9, $9, $9, $9)`,
      [
        REQ_EXPIRED,
        REQ_ACTIVE,
        REQ_OMITTED,
        ORG_A,
        VK_STORE,
        VK_NO_STORE,
        GATEWAY_INSTANCE_ID,
        oldDate,
        recentDate,
      ],
    );

    await ownerPool.query(
      `INSERT INTO provider_attempts (
         attempt_id, request_id, org_id, virtual_key_id, attempt_number,
         gateway_instance_id, gateway_epoch, billing_period, provider, model,
         status, outcome, estimated_cost_microdollars, actual_cost_microdollars, cost_status,
         admitted_at, hard_deadline_at, settled_at, created_at
       ) VALUES
         ($1, $2, $3, $4, 1, $5, 1, '2026-12', 'openai', 'gpt-4o', 'settled', 'completed', 1000, 1200, 'confirmed', $6, $6, $6, $6)`,
      [ATT_EXPIRED, REQ_EXPIRED, ORG_A, VK_STORE, GATEWAY_INSTANCE_ID, oldDate],
    );

    await ownerPool.query(
      `INSERT INTO trace_payloads (request_id, org_id, request_body, response_text, truncated, expires_at)
       VALUES
         ($1, $3, '{"prompt":"old"}'::jsonb, 'old response', FALSE, '2026-12-08T00:00:00.000Z'),
         ($2, $3, '{"prompt":"new"}'::jsonb, 'new response', TRUE, '2026-12-17T00:00:00.000Z')`,
      [REQ_EXPIRED, REQ_ACTIVE, ORG_A],
    );
  }, 60000);

  afterAll(async () => {
    await appPool?.end();
    await workerPool?.end();
    await ownerPool?.end();
    await db?.drop();
    await cluster?.stop();
  });

  it('SW-4.4.3: deletes only expired trace_payloads, is idempotent, and preserves financial records', async () => {
    const now = new Date('2026-12-10T12:00:00.000Z');
    const firstSweep = await runTraceRetentionSweep({
      pool: workerPool,
      now,
      batchSize: 10,
    });
    expect(firstSweep.orgsProcessed).toBe(1);
    expect(firstSweep.deletedCount).toBe(1);

    // Idempotent second sweep
    const secondSweep = await runTraceRetentionSweep({
      pool: workerPool,
      now,
      batchSize: 10,
    });
    expect(secondSweep.deletedCount).toBe(0);

    // Financial records preserved
    const attRes = await ownerPool.query(
      `SELECT attempt_id FROM provider_attempts WHERE attempt_id = $1`,
      [ATT_EXPIRED],
    );
    expect(attRes.rows.length).toBe(1);
  });

  it('SW-4.4.2: returns explicit payload status indicators', async () => {
    const now = new Date('2026-12-10T12:00:00.000Z');

    const active = await service.getRequestPayload(ORG_A, REQ_ACTIVE, now);
    expect(active.status).toBe('truncated');
    expect(active.truncated).toBe(true);
    expect(active.requestBody).toEqual({ prompt: 'new' });

    const expired = await service.getRequestPayload(ORG_A, REQ_EXPIRED, now);
    expect(expired.status).toBe('expired');
    expect(expired.piiRedactionApplied).toBe(true);
    expect(expired.piiRedactedCount).toBe(2);
    expect(expired.requestBody).toBeNull();

    const omitted = await service.getRequestPayload(ORG_A, REQ_OMITTED, now);
    expect(omitted.status).toBe('omitted_by_policy');
    expect(omitted.requestBody).toBeNull();
  });

  it('prunes expired exact and semantic entries using the worker role, without touching another tenant', async () => {
    const orgB = '22222222-2222-4222-8222-222222222222';
    await ownerPool.query(
      `INSERT INTO organizations (id, name, monthly_budget_microdollars, kek_version, wrapped_dek, dek_iv, dek_auth_tag)
       VALUES ($1, 'Org B', 5000000, 1, decode('01', 'hex'), decode('02', 'hex'), decode('03', 'hex'))`,
      [orgB],
    );
    const exactRepo = new ExactCacheRepository(appPool);
    const semanticRepo = new SemanticCacheRepository(appPool);
    const vector = Array.from({ length: 384 }, (_, i) => (i === 0 ? 1 : 0));
    const now = new Date();
    const cutoff = new Date(now.getTime() + 30_000);
    for (const orgId of [ORG_A, orgB]) {
      await exactRepo.upsert({
        orgId,
        requestHmac: 'expired-fixture',
        provider: 'mock',
        model: 'mock-deterministic-v1',
        contextVersion: 'test',
        canonicalResponse: { text: 'fixture' },
        ttlMs: 10_000,
      });
      await semanticRepo.insert({
        orgId,
        contextHash: 'expired-fixture',
        promptText: 'synthetic prompt',
        embedding: vector,
        embeddingModel: 'test-model',
        canonicalResponse: { text: 'fixture' },
        ttlMs: 10_000,
      });
    }
    await exactRepo.upsert({
      orgId: ORG_A,
      requestHmac: 'active-fixture',
      provider: 'mock',
      model: 'mock-deterministic-v1',
      contextVersion: 'test',
      canonicalResponse: { text: 'fixture' },
      ttlMs: 60_000,
    });
    await semanticRepo.insert({
      orgId: ORG_A,
      contextHash: 'active-fixture',
      promptText: 'synthetic active prompt',
      embedding: vector,
      embeddingModel: 'test-model',
      canonicalResponse: { text: 'fixture' },
      ttlMs: 60_000,
    });

    const sweep = await runTraceRetentionSweep({
      pool: workerPool,
      orgIds: [ORG_A],
      now: cutoff,
      batchSize: 1,
    });
    expect(sweep.exactCacheDeletedCount).toBe(1);
    expect(sweep.semanticCacheDeletedCount).toBe(1);
    for (const table of ['exact_cache_entries', 'semantic_cache_entries']) {
      const { rows } = await ownerPool.query<{ org_id: string; count: number }>(
        `SELECT org_id, count(*)::int AS count FROM ${table} GROUP BY org_id ORDER BY org_id`,
      );
      expect(rows).toEqual([
        { org_id: ORG_A, count: 1 },
        { org_id: orgB, count: 1 },
      ]);
    }
    expect(await exactRepo.lookup(ORG_A, 'active-fixture')).not.toBeNull();
    expect(await exactRepo.lookup(orgB, 'active-fixture')).toBeNull();
    expect(await semanticRepo.findNearest(ORG_A, 'active-fixture', vector)).toHaveLength(1);
    expect(await semanticRepo.findNearest(orgB, 'active-fixture', vector)).toHaveLength(0);
  });
});
