import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import fastify from 'fastify';
import { ObservabilityError, ObservabilityService } from './observability.js';
import { registerObservabilityRoutes } from '../routes/observability.js';
import { installAuthorizationBoundary } from '../auth/authorization.js';
import type { SessionService } from '../auth/session.js';
import type { VirtualKeyAuthenticatorService } from '../auth/virtual-key-authenticator.js';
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
const ORG_B = '22222222-2222-4222-8222-222222222222';
const ORG_EMPTY = '33333333-3333-4333-8333-333333333333';
const VK_A1 = '66666666-6666-4666-8666-666666666661';
const VK_A2 = '66666666-6666-4666-8666-666666666662';
const VK_B1 = '66666666-6666-4666-8666-666666666663';
const GATEWAY_INSTANCE_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

const REQ_1 = '00000000-0000-4000-8000-000000000001';
const REQ_2 = '00000000-0000-4000-8000-000000000002';
const REQ_3 = '00000000-0000-4000-8000-000000000003';
const REQ_4 = '00000000-0000-4000-8000-000000000004';
const REQ_B1 = '00000000-0000-4000-8000-0000000000b1';

const ATT_1 = '10000000-0000-4000-8000-000000000001';
const ATT_2A = '10000000-0000-4000-8000-00000000002a';
const ATT_2B = '10000000-0000-4000-8000-00000000002b';
const ATT_3 = '10000000-0000-4000-8000-000000000003';

describe('SW-4.1: ObservabilityService & HTTP routes PostgreSQL integration', () => {
  let cluster: DisposableCluster;
  let db: DisposableDatabase;
  let appPool: pg.Pool;
  let ownerPool: pg.Pool;
  let service: ObservabilityService;

  beforeAll(async () => {
    cluster = await startDisposableCluster();
    const passwords = createRolePasswords();
    db = await createDisposableDatabase(cluster, 'observability_test');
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

    ownerPool = new pg.Pool({
      connectionString: db.url,
    });
    appPool = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_app', passwords.gateway_app),
    });

    service = new ObservabilityService({ pool: appPool });

    // Seed organizations, virtual keys, requests, attempts, and adjustments
    await ownerPool.query(
      `INSERT INTO organizations (id, name, monthly_budget_microdollars, kek_version, wrapped_dek, dek_iv, dek_auth_tag)
       VALUES
         ($1, 'Org A', 5000000, 1, '\\x01', '\\x02', '\\x03'),
         ($2, 'Org B', 1000000, 1, '\\x01', '\\x02', '\\x03'),
         ($3, 'Org Empty', 2500000, 1, '\\x01', '\\x02', '\\x03')`,
      [ORG_A, ORG_B, ORG_EMPTY],
    );

    await ownerPool.query(
      `INSERT INTO virtual_keys (id, org_id, name, key_prefix, key_hash, allowed_models, rpm_limit, tpm_limit, concurrent_stream_limit)
       VALUES
         ($1, $4, 'Key A1', 'sy_a1', '\\x0101', ARRAY['gpt-4o'], 60, 100000, 5),
         ($2, $4, 'Key A2', 'sy_a2', '\\x0202', ARRAY['gpt-4o-mini'], 60, 100000, 5),
         ($3, $5, 'Key B1', 'sy_b1', '\\x0303', ARRAY['gpt-4o'], 60, 100000, 5)`,
      [VK_A1, VK_A2, VK_B1, ORG_A, ORG_B],
    );

    const t1 = '2026-12-10T10:00:00.000Z';
    const tEqual = '2026-12-10T11:00:00.000123Z';
    const t4 = '2026-12-10T12:00:00.000Z';

    await ownerPool.query(
      `INSERT INTO gateway_requests (
         request_id, org_id, virtual_key_id, gateway_instance_id, gateway_epoch,
         requested_model, billing_period, status, final_provider, final_model,
         attempt_count, cache_status, http_status, ttft_ms, total_latency_ms,
         pii_redacted_count, error_code, admitted_at, deadline_at, created_at, finalized_at
       ) VALUES
         ($1, $6, $7, $10, 1, 'gpt-4o', '2026-12', 'completed', 'openai', 'gpt-4o', 1, 'miss', 200, 100, 500, 0, NULL, $11, $11, $11, $11),
         ($2, $6, $7, $10, 1, 'gpt-4o', '2026-12', 'completed', 'openai', 'gpt-4o', 2, 'miss', 200, 200, 1000, 1, NULL, $12, $12, $12, $12),
         ($3, $6, $8, $10, 1, 'gpt-4o-mini', '2026-12', 'failed', 'openai', 'gpt-4o-mini', 1, 'bypass', 502, NULL, NULL, 0, 'UPSTREAM_ERROR', $12, $12, $12, $12),
         ($4, $6, $8, $10, 1, 'gpt-4o-mini', '2026-12', 'completed', 'openai', 'gpt-4o-mini', 0, 'exact_hit', 200, 10, 20, 0, NULL, $13, $13, $13, $13),
         ($5, $9, $14, $10, 1, 'gpt-4o', '2026-12', 'completed', 'openai', 'gpt-4o', 1, 'miss', 200, 50, 150, 0, NULL, $13, $13, $13, $13)`,
      [
        REQ_1,
        REQ_2,
        REQ_3,
        REQ_4,
        REQ_B1,
        ORG_A,
        VK_A1,
        VK_A2,
        ORG_B,
        GATEWAY_INSTANCE_ID,
        t1,
        tEqual,
        t4,
        VK_B1,
      ],
    );

    // Attempts:
    // ATT_1: confirmed 100000
    // ATT_2A: confirmed 20000 (failed primary)
    // ATT_2B: confirmed 250000 (succeeded fallback)
    // ATT_3: estimated 50000
    await ownerPool.query(
      `INSERT INTO provider_attempts (
         attempt_id, request_id, org_id, virtual_key_id, attempt_number,
         gateway_instance_id, gateway_epoch, billing_period, provider, model,
         sanitized_fields, status, outcome, tokens_in, tokens_out, duration_ms, http_status,
         estimated_cost_microdollars, actual_cost_microdollars, cost_status,
         admitted_at, hard_deadline_at, settled_at, created_at
       ) VALUES
         ($1, $5, $8, $9, 1, $11, 1, '2026-12', 'openai', 'gpt-4o', '{}', 'settled', 'completed', 100, 50, 500, 200, 90000, 100000, 'confirmed', $12, $12, $12, $12),
         ($2, $6, $8, $9, 1, $11, 1, '2026-12', 'openai', 'gpt-4o', '{"email"}', 'settled', 'pre_token_error', 50, 0, 120, 502, 20000, 20000, 'confirmed', $13, $13, $13, $13),
         ($3, $6, $8, $9, 2, $11, 1, '2026-12', 'openai', 'gpt-4o', '{"email"}', 'settled', 'completed', 100, 80, 880, 200, 200000, 250000, 'confirmed', $13, $13, $13, $13),
         ($4, $7, $8, $10, 1, $11, 1, '2026-12', 'openai', 'gpt-4o-mini', '{}', 'reserved', NULL, NULL, NULL, NULL, NULL, 50000, NULL, 'estimated', $13, $13, NULL, $13)`,
      [
        ATT_1,
        ATT_2A,
        ATT_2B,
        ATT_3,
        REQ_1,
        REQ_2,
        REQ_3,
        ORG_A,
        VK_A1,
        VK_A2,
        GATEWAY_INSTANCE_ID,
        t1,
        tEqual,
      ],
    );

    // Two adjustments on ATT_1 (+15000 and -5000 => net +10000) to verify no join duplication
    await ownerPool.query(
      `INSERT INTO provider_cost_adjustments (
         adjustment_id, attempt_id, org_id,
         previous_cost_microdollars, corrected_cost_microdollars, delta_microdollars,
         source, source_reference
       ) VALUES
         ('20000000-0000-4000-8000-000000000001', $1, $2, 100000, 115000, 15000, 'provider_usage', 'ref-1'),
         ('20000000-0000-4000-8000-000000000002', $1, $2, 115000, 110000, -5000, 'manual_review', 'ref-2')`,
      [ATT_1, ORG_A],
    );
  }, 60000);

  afterAll(async () => {
    await appPool?.end();
    await ownerPool?.end();
    await db?.drop();
    await cluster?.stop();
  });

  it('SW-4.1.1: returns exact canonical usage and budget summary without join duplication', async () => {
    const summary = await service.getUsageBudgetSummary(ORG_A, '2026-12');
    expect(summary).toEqual({
      orgId: ORG_A,
      billingPeriod: '2026-12',
      monthlyBudgetMicrodollars: '5000000',
      confirmedBaseCostMicrodollars: '370000', // 100000 + 20000 + 250000
      estimatedBaseCostMicrodollars: '0',
      reservedEstimateMicrodollars: '50000',
      costAdjustmentsMicrodollars: '10000', // +15000 - 5000
      canonicalSpendMicrodollars: '380000', // 370000 + 10000, excluding reserved
      remainingBudgetMicrodollars: '4620000', // 5000000 - 380000
      logicalRequestCount: 4,
      providerAttemptCount: 4,
    });

    const emptySummary = await service.getUsageBudgetSummary(ORG_EMPTY, '2026-12');
    expect(emptySummary).toEqual({
      orgId: ORG_EMPTY,
      billingPeriod: '2026-12',
      monthlyBudgetMicrodollars: '2500000',
      confirmedBaseCostMicrodollars: '0',
      estimatedBaseCostMicrodollars: '0',
      reservedEstimateMicrodollars: '0',
      costAdjustmentsMicrodollars: '0',
      canonicalSpendMicrodollars: '0',
      remainingBudgetMicrodollars: '2500000',
      logicalRequestCount: 0,
      providerAttemptCount: 0,
    });
  });

  it('SW-4.1.2: computes aggregates, excludes NULL latencies, and handles empty orgs', async () => {
    const agg = await service.getAggregates(ORG_A, {
      from: '2026-12-10T09:00:00.000Z',
      to: '2026-12-10T13:00:00.000Z',
      bucket: 'hour',
    });

    expect(agg.totalRequests).toBe(4);
    expect(agg.completedRequests).toBe(3);
    expect(agg.failedRequests).toBe(1);
    expect(agg.inProgressRequests).toBe(0);
    expect(agg.successRate).toBe(0.75);

    // Non-null ttft_ms values: [10, 100, 200] -> p50 = 100, p95 = 190
    expect(agg.p50TtftMs).toBe(100);
    expect(agg.p95TtftMs).toBeCloseTo(190, 5);
    // Non-null total_latency_ms values: [20, 500, 1000] -> p50 = 500, p95 = 950
    expect(agg.p50TotalLatencyMs).toBe(500);
    expect(agg.p95TotalLatencyMs).toBeCloseTo(950, 5);

    expect(agg.timeBuckets.length).toBe(3);

    const emptyAgg = await service.getAggregates(ORG_EMPTY, {
      from: '2026-12-10T09:00:00.000Z',
      to: '2026-12-10T13:00:00.000Z',
    });
    expect(emptyAgg.totalRequests).toBe(0);
    expect(emptyAgg.successRate).toBeNull();
    expect(emptyAgg.p50TtftMs).toBeNull();
    expect(emptyAgg.providerDistribution).toEqual([]);
    expect(emptyAgg.modelDistribution).toEqual([]);
    expect(emptyAgg.timeBuckets).toEqual([]);
  });

  it('SW-4.1.3: supports keyset pagination with equal timestamps and filters without cross-tenant leakage', async () => {
    const page1 = await service.listTraces(ORG_A, { limit: 2 });
    expect(page1.items.map((i) => i.requestId)).toEqual([REQ_4, REQ_3]);
    expect(page1.hasMore).toBe(true);
    expect(page1.nextCursor).not.toBeNull();

    const page2 = await service.listTraces(ORG_A, { limit: 2, cursor: page1.nextCursor! });
    expect(page2.items.map((i) => i.requestId)).toEqual([REQ_2, REQ_1]);
    expect(page2.hasMore).toBe(false);
    expect(page2.nextCursor).toBeNull();

    const filtered = await service.listTraces(ORG_A, {
      status: 'completed',
      virtualKeyId: VK_A2,
      cacheStatus: 'exact_hit',
    });
    expect(filtered.items.map((i) => i.requestId)).toEqual([REQ_4]);
  });

  it('SW-4.1.4: returns ordered request & attempt detail and rejects wrong-tenant IDs', async () => {
    const detail = await service.getRequestDetail(ORG_A, REQ_2);
    expect(detail.requestId).toBe(REQ_2);
    expect(detail.attempts.length).toBe(2);
    expect(detail.attempts[0]!.attemptNumber).toBe(1);
    expect(detail.attempts[0]!.isPrimary).toBe(true);
    expect(detail.attempts[0]!.isFallback).toBe(false);
    expect(detail.attempts[1]!.attemptNumber).toBe(2);
    expect(detail.attempts[1]!.isPrimary).toBe(false);
    expect(detail.attempts[1]!.isFallback).toBe(true);
    expect(detail.canonicalFinalCostMicrodollars).toBe('270000');

    const detailWithAdj = await service.getRequestDetail(ORG_A, REQ_1);
    expect(detailWithAdj.totalAdjustmentMicrodollars).toBe('10000');
    expect(detailWithAdj.canonicalFinalCostMicrodollars).toBe('110000');
    expect(detailWithAdj.attempts[0]!.adjustments.length).toBe(2);

    await expect(service.getRequestDetail(ORG_A, REQ_B1)).rejects.toThrow(ObservabilityError);
  });

  it('enforces browser admin/member access and rejects anonymous and virtual-key principals', async () => {
    const app = fastify();
    const mockSessionService = {
      extractSessionSecretFromCookieHeader: (cookieHeader: string | undefined) => {
        if (!cookieHeader) return null;
        if (cookieHeader.includes('admin-token')) return 'admin-token';
        if (cookieHeader.includes('member-token')) return 'member-token';
        return null;
      },
      resolveAndValidateSession: async (token: string) => {
        if (token === 'admin-token') {
          return {
            valid: true,
            user: { id: 'u1', orgId: ORG_A, role: 'admin', emailNormalized: 'a@test.local' },
            session: { sessionIdHash: Buffer.from('1'), userId: 'u1', orgId: ORG_A },
          };
        }
        if (token === 'member-token') {
          return {
            valid: true,
            user: { id: 'u2', orgId: ORG_A, role: 'member', emailNormalized: 'm@test.local' },
            session: { sessionIdHash: Buffer.from('2'), userId: 'u2', orgId: ORG_A },
          };
        }
        return { valid: false };
      },
    } as unknown as SessionService;

    const mockVkAuth = {
      authenticate: async () => ({
        status: 'authenticated',
        principal: { type: 'virtual_key', keyId: VK_A1, orgId: ORG_A },
      }),
    } as unknown as VirtualKeyAuthenticatorService;

    installAuthorizationBoundary(app, {
      sessionService: mockSessionService,
      trustedOrigin: 'http://localhost:3000',
      virtualKeyAuthenticator: mockVkAuth,
    });
    await registerObservabilityRoutes(app, { pool: appPool, service });

    // Anonymous -> 401
    const anonRes = await app.inject({ method: 'GET', url: '/api/observability/usage' });
    expect(anonRes.statusCode).toBe(401);

    // Virtual key -> rejected (401/403)
    const vkRes = await app.inject({
      method: 'GET',
      url: '/api/observability/usage',
      headers: { authorization: 'Bearer sk-sw-test' },
    });
    expect([401, 403]).toContain(vkRes.statusCode);

    // Member -> 200
    const memberRes = await app.inject({
      method: 'GET',
      url: '/api/observability/usage?billingPeriod=2026-12',
      headers: { cookie: 'switchyard_session=member-token' },
    });
    expect(memberRes.statusCode, memberRes.body).toBe(200);

    // Admin -> 200
    const adminRes = await app.inject({
      method: 'GET',
      url: `/api/observability/requests/${REQ_1}`,
      headers: { cookie: 'switchyard_session=admin-token' },
    });
    expect(adminRes.statusCode).toBe(200);

    await app.close();
  });
});
