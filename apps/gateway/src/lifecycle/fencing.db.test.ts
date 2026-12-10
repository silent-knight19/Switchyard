import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import { runMigrations } from '../db/migrate.js';
import { GATEWAY_EPOCH_XACT_LOCK_KEY, toPgBigintParam } from '../db/advisory-locks.js';
import { withTenant } from '../db/tenant.js';
import {
  EpochMismatchError,
  VirtualKeyNotFoundError,
  VirtualKeyRevokedError,
  verifyAdmissionFencing,
} from '../db/admission-fencing.js';
import {
  bootstrapDatabase,
  createDisposableDatabase,
  createRolePasswords,
  roleConnectionString,
  startDisposableCluster,
  type DisposableCluster,
  type DisposableDatabase,
} from '../db/test/disposable-pg.js';
import {
  SingletonLockContentionError,
  acquireSingletonAndIncrementEpoch,
} from './singleton-epoch.js';

describe('singleton-epoch & admission-fencing (SW-2.2.2, SW-2.2.3)', () => {
  let cluster: DisposableCluster;
  let db: DisposableDatabase;
  let appPool: pg.Pool;
  let adminPool: pg.Pool;

  const passwords = createRolePasswords();

  beforeAll(async () => {
    cluster = await startDisposableCluster();
    db = await createDisposableDatabase(cluster, 'fencing_test');
    await bootstrapDatabase(db, passwords);

    adminPool = new pg.Pool({
      connectionString: db.url,
    });
    await runMigrations(adminPool);
    await adminPool.query(
      'INSERT INTO public.gateway_control (id, gateway_epoch, updated_at) VALUES (1, 1, NOW()) ON CONFLICT (id) DO NOTHING',
    );

    appPool = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_app', passwords.gateway_app),
    });
  }, 60_000);

  afterAll(async () => {
    await appPool?.end();
    await adminPool?.end();
    await db?.drop();
    await cluster?.stop();
  }, 30_000);

  function startupConfig() {
    const dbUrl = new URL(db.url);
    return {
      host: dbUrl.hostname,
      port: Number(dbUrl.port || 5432),
      database: dbUrl.pathname.slice(1),
      user: 'gateway_startup',
      password: passwords.gateway_startup,
    };
  }

  async function waitForBlockedSession(blockerPid: number): Promise<void> {
    for (let attempt = 0; attempt < 200; attempt++) {
      const result = await adminPool.query<{ blocked: boolean }>(
        `SELECT EXISTS (
           SELECT 1 FROM pg_catalog.pg_stat_activity
           WHERE $1::integer = ANY(pg_catalog.pg_blocking_pids(pid))
         ) AS blocked`,
        [blockerPid],
      );
      if (result.rows[0]?.blocked) {
        return;
      }
      await delay(10);
    }
    throw new Error('Expected PostgreSQL lock waiter did not appear');
  }

  it('serializes startup behind a transaction holding the shared epoch lock', async () => {
    const holder = await appPool.connect();
    const pid = await holder.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
    await holder.query('BEGIN');
    await holder.query('SELECT pg_advisory_xact_lock_shared($1::bigint)', [
      toPgBigintParam(GATEWAY_EPOCH_XACT_LOCK_KEY),
    ]);
    const before = await holder.query<{ gateway_epoch: string }>(
      'SELECT gateway_epoch FROM public.gateway_control WHERE id = 1',
    );
    const starting = acquireSingletonAndIncrementEpoch(startupConfig());
    try {
      await waitForBlockedSession(pid.rows[0]!.pid);
    } finally {
      await holder.query('ROLLBACK');
      holder.release();
      const started = await starting;
      try {
        expect(started.epoch).toBe(BigInt(before.rows[0]!.gateway_epoch) + 1n);
      } finally {
        await started.release();
      }
    }
  });

  it('acquires singleton lock, increments epoch, and rejects concurrent startup', async () => {
    const session1 = await acquireSingletonAndIncrementEpoch(startupConfig());
    try {
      expect(session1.epoch).toBeGreaterThan(0n);
      await expect(session1.verifyLock()).resolves.toBeUndefined();

      await expect(acquireSingletonAndIncrementEpoch(startupConfig())).rejects.toThrow(
        SingletonLockContentionError,
      );
    } finally {
      await session1.release();
    }

    const session2 = await acquireSingletonAndIncrementEpoch(startupConfig());
    try {
      expect(session2.epoch).toBe(session1.epoch + 1n);
      await session2.client.query('SELECT pg_catalog.pg_advisory_unlock_all()');
      await expect(session2.verifyLock()).rejects.toThrow(
        'Gateway singleton advisory lock was lost',
      );
    } finally {
      await session2.release();
    }
  });

  it('verifies epoch and virtual key status in admission transaction', async () => {
    const orgId = randomUUID();
    const activeKeyId = randomUUID();
    const revokedKeyId = randomUUID();
    const missingKeyId = randomUUID();

    await adminPool.query(
      `INSERT INTO public.organizations (id, name, monthly_budget_microdollars, kek_version, wrapped_dek, dek_iv, dek_auth_tag)
       VALUES ($1, 'Test Org', 1000000, 1, $2, $3, $4)`,
      [orgId, Buffer.from('test-wrapped-dek'), Buffer.alloc(12, 1), Buffer.alloc(16, 2)],
    );
    await adminPool.query(
      `INSERT INTO public.virtual_keys (id, org_id, name, key_prefix, key_hash, allowed_models, rpm_limit, tpm_limit, concurrent_stream_limit)
       VALUES ($1, $2, 'Active Key', 'sk_test_1', $3, '{}', 60, 100000, 5)`,
      [activeKeyId, orgId, Buffer.from('active-hash-' + activeKeyId)],
    );
    await adminPool.query(
      `INSERT INTO public.virtual_keys (id, org_id, name, key_prefix, key_hash, allowed_models, rpm_limit, tpm_limit, concurrent_stream_limit, revoked_at)
       VALUES ($1, $2, 'Revoked Key', 'sk_test_2', $3, '{}', 60, 100000, 5, NOW())`,
      [revokedKeyId, orgId, Buffer.from('revoked-hash-' + revokedKeyId)],
    );

    const { rows } = await adminPool.query<{ gateway_epoch: string }>(
      'SELECT gateway_epoch FROM public.gateway_control WHERE id = 1',
    );
    const currentEpoch = BigInt(rows[0]!.gateway_epoch);

    const verified = await withTenant(appPool, orgId, (client) =>
      verifyAdmissionFencing(client, {
        expectedEpoch: currentEpoch,
        orgId,
        virtualKeyId: activeKeyId,
      }),
    );
    expect(verified).toEqual({
      id: activeKeyId,
      orgId,
      epoch: currentEpoch,
    });

    const administrator = await adminPool.connect();
    const pid = await administrator.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
    await administrator.query('BEGIN');
    await administrator.query('UPDATE public.virtual_keys SET revoked_at = NOW() WHERE id = $1', [
      activeKeyId,
    ]);
    const admission = withTenant(appPool, orgId, (client) =>
      verifyAdmissionFencing(client, {
        expectedEpoch: currentEpoch,
        orgId,
        virtualKeyId: activeKeyId,
      }),
    );
    const denied = expect(admission).rejects.toThrow(VirtualKeyRevokedError);
    try {
      await waitForBlockedSession(pid.rows[0]!.pid);
      await administrator.query('COMMIT');
      await denied;
    } finally {
      await administrator.query('ROLLBACK');
      administrator.release();
    }

    await expect(
      withTenant(appPool, orgId, (client) =>
        verifyAdmissionFencing(client, {
          expectedEpoch: currentEpoch + 999n,
          orgId,
          virtualKeyId: activeKeyId,
        }),
      ),
    ).rejects.toThrow(EpochMismatchError);

    await expect(
      withTenant(appPool, orgId, (client) =>
        verifyAdmissionFencing(client, {
          expectedEpoch: currentEpoch,
          orgId,
          virtualKeyId: revokedKeyId,
        }),
      ),
    ).rejects.toThrow(VirtualKeyRevokedError);

    await expect(
      withTenant(appPool, orgId, (client) =>
        verifyAdmissionFencing(client, {
          expectedEpoch: currentEpoch,
          orgId,
          virtualKeyId: missingKeyId,
        }),
      ),
    ).rejects.toThrow(VirtualKeyNotFoundError);
  });
});
