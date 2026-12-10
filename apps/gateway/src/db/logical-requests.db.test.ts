import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import {
  admitLogicalRequest,
  finalizeLogicalRequest,
  LogicalRequestNotFoundError,
  LogicalRequestTerminalConflictError,
} from './logical-requests.js';
import { runMigrations } from './migrate.js';
import { withTenant } from './tenant.js';
import {
  bootstrapDatabase,
  createDisposableDatabase,
  createRolePasswords,
  roleConnectionString,
  startDisposableCluster,
  type DisposableCluster,
  type DisposableDatabase,
} from './test/disposable-pg.js';

const ORG_A = '11111111-1111-4111-8111-111111111111';
const ORG_B = '22222222-2222-4222-8222-222222222222';
const VK_A = '66666666-6666-4666-8666-666666666667';
const GATEWAY_INSTANCE_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

describe('SW-2.1.3: logical-requests durable admission & finalization', () => {
  let cluster: DisposableCluster;
  let db: DisposableDatabase;
  let appPool: pg.Pool;
  let ownerPool: pg.Pool;

  beforeAll(async () => {
    cluster = await startDisposableCluster();
    const passwords = createRolePasswords();
    db = await createDisposableDatabase(cluster, 'logical_requests_test');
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

    // Seed organizations and virtual key as owner
    await ownerPool.query(
      `
      INSERT INTO organizations (id, name, monthly_budget_microdollars, kek_version, wrapped_dek, dek_iv, dek_auth_tag)
      VALUES ($1, 'Org A', 100000000, 1, $3, $4, $5), ($2, 'Org B', 100000000, 1, $3, $4, $5)
      `,
      [
        ORG_A,
        ORG_B,
        Buffer.from('test-wrapped-dek', 'utf8'),
        Buffer.alloc(12, 1),
        Buffer.alloc(16, 2),
      ],
    );
    await ownerPool.query(
      `
      INSERT INTO virtual_keys (id, org_id, name, key_prefix, key_hash, allowed_models, rpm_limit, tpm_limit, concurrent_stream_limit)
      VALUES ($1, $2, 'Key A', 'gw_live_a', $3, ARRAY['gpt-4o-mini'], 60, 100000, 10)
      `,
      [VK_A, ORG_A, Buffer.from('key-hash-a-0123456789abcdef', 'utf8')],
    );
  }, 60_000);

  afterAll(async () => {
    await appPool?.end();
    await ownerPool?.end();
    if (cluster) {
      await cluster.stop();
    }
  });

  it('admits a logical request using PostgreSQL clock and UTC billing_period', async () => {
    const requestId = '10000000-0000-4000-8000-000000000001';
    const deadlineAt = new Date(Date.now() + 60_000);

    const record = await admitLogicalRequest(appPool, {
      requestId,
      orgId: ORG_A,
      virtualKeyId: VK_A,
      gatewayInstanceId: GATEWAY_INSTANCE_ID,
      gatewayEpoch: 1n,
      requestedModel: 'gpt-4o-mini',
      deadlineAt,
    });

    expect(record.requestId).toBe(requestId);
    expect(record.orgId).toBe(ORG_A);
    expect(record.status).toBe('in_progress');
    expect(record.gatewayEpoch).toBe(1n);
    expect(record.admittedAt).toBeInstanceOf(Date);
    const expectedPeriod = record.admittedAt.toISOString().slice(0, 7);
    expect(record.billingPeriod).toBe(expectedPeriod);
  });

  it('enforces UTC billing_period at month boundaries and immutability on update', async () => {
    const requestId = '10000000-0000-4000-8000-000000000002';

    // 2026-01-31T23:59:59-05:00 is 2026-02-01T04:59:59Z in UTC -> must be 2026-02, not 2026-01
    await expect(
      withTenant(appPool, ORG_A, async (client) => {
        await client.query(
          `
          INSERT INTO gateway_requests (
            request_id, org_id, virtual_key_id, gateway_instance_id, gateway_epoch,
            requested_model, billing_period, status, cache_status, admitted_at, deadline_at
          ) VALUES (
            $1, $2, $3, $4, 1, 'gpt-4o-mini', '2026-01', 'in_progress', 'miss',
            '2026-01-31T23:59:59-05:00'::timestamptz, '2026-02-01T05:00:59Z'::timestamptz
          )
          `,
          [requestId, ORG_A, VK_A, GATEWAY_INSTANCE_ID],
        );
      }),
    ).rejects.toThrow(/chk_gateway_requests_billing_period/);

    // Valid UTC month-boundary insert: 2026-01-31T23:59:59Z -> 2026-01
    await withTenant(appPool, ORG_A, async (client) => {
      await client.query(
        `
        INSERT INTO gateway_requests (
          request_id, org_id, virtual_key_id, gateway_instance_id, gateway_epoch,
          requested_model, billing_period, status, cache_status, admitted_at, deadline_at
        ) VALUES (
          $1, $2, $3, $4, 1, 'gpt-4o-mini', '2026-01', 'in_progress', 'miss',
          '2026-01-31T23:59:59Z'::timestamptz, '2026-02-01T00:00:59Z'::timestamptz
        )
        `,
        [requestId, ORG_A, VK_A, GATEWAY_INSTANCE_ID],
      );
    });

    // Immutability trigger blocks changing billing_period
    await expect(
      withTenant(appPool, ORG_A, async (client) => {
        await client.query(
          `UPDATE gateway_requests SET billing_period = '2026-02' WHERE request_id = $1`,
          [requestId],
        );
      }),
    ).rejects.toThrow(/billing_period is immutable/);
  });

  it('finalizes idempotently on repeated calls and rejects conflicting terminal transitions', async () => {
    const requestId = '10000000-0000-4000-8000-000000000003';
    await admitLogicalRequest(appPool, {
      requestId,
      orgId: ORG_A,
      virtualKeyId: VK_A,
      gatewayInstanceId: GATEWAY_INSTANCE_ID,
      gatewayEpoch: 1n,
      requestedModel: 'gpt-4o-mini',
      deadlineAt: new Date(Date.now() + 60_000),
    });

    const first = await finalizeLogicalRequest(appPool, {
      requestId,
      orgId: ORG_A,
      status: 'completed',
      finalProvider: 'openai',
      finalModel: 'gpt-4o-mini',
      attemptCount: 1,
      httpStatus: 200,
      ttftMs: 120,
      totalLatencyMs: 450,
    });
    expect(first.transitioned).toBe(true);
    expect(first.idempotent).toBe(false);
    expect(first.request.status).toBe('completed');
    expect(first.request.finalizedAt).toBeInstanceOf(Date);

    // Repeated finalization with same terminal status is idempotent
    const second = await finalizeLogicalRequest(appPool, {
      requestId,
      orgId: ORG_A,
      status: 'completed',
      finalProvider: 'openai',
      finalModel: 'gpt-4o-mini',
      attemptCount: 1,
      httpStatus: 200,
    });
    expect(second.transitioned).toBe(false);
    expect(second.idempotent).toBe(true);
    expect(second.request.finalizedAt?.getTime()).toBe(first.request.finalizedAt?.getTime());

    // Conflicting terminal status is rejected
    await expect(
      finalizeLogicalRequest(appPool, {
        requestId,
        orgId: ORG_A,
        status: 'failed',
        errorCode: 'late_error',
      }),
    ).rejects.toBeInstanceOf(LogicalRequestTerminalConflictError);

    // Wrong tenant cannot see or finalize the request
    await expect(
      finalizeLogicalRequest(appPool, {
        requestId,
        orgId: ORG_B,
        status: 'completed',
      }),
    ).rejects.toBeInstanceOf(LogicalRequestNotFoundError);
  });
});
