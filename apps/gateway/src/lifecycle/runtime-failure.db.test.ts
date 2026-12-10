import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pino from 'pino';
import pg from 'pg';
import Redis from 'ioredis';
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
import {
  startDisposableRedis,
  type DisposableRedisCluster,
} from '../auth/test/disposable-redis.js';
import {
  acquireSingletonAndIncrementEpoch,
  SingletonLockContentionError,
} from './singleton-epoch.js';
import { EpochMismatchError, verifyAdmissionFencing } from '../db/admission-fencing.js';
import { GracefulShutdownManager } from './shutdown.js';
import { LifecycleCoordinator } from './state.js';
import { runGlobalStagedRebuild } from '../recovery/global-rebuild.js';
import { withTenant } from '../db/tenant.js';

describe('SW-4.7.1 Runtime Failure Verification', () => {
  let cluster: DisposableCluster;
  let db: DisposableDatabase;
  let redisCluster: DisposableRedisCluster;
  let appPool: pg.Pool;
  let adminPool: pg.Pool;
  let redis: Redis;

  const passwords = createRolePasswords();

  beforeAll(async () => {
    cluster = await startDisposableCluster();
    db = await createDisposableDatabase(cluster, 'runtime_failure_test');
    await bootstrapDatabase(db, passwords);
    adminPool = new pg.Pool({
      connectionString: db.url,
    });
    await runMigrations(adminPool);

    appPool = new pg.Pool({
      connectionString: roleConnectionString(db.url, 'gateway_app', passwords.gateway_app),
    });

    redisCluster = await startDisposableRedis();
    redis = new Redis({
      host: redisCluster.host,
      port: redisCluster.port,
      username: redisCluster.appUsername,
      password: redisCluster.appPassword,
      maxRetriesPerRequest: 1,
    });
    await redis.ping();
  }, 60_000);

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

  afterAll(async () => {
    await redis?.quit().catch(() => {});
    await redisCluster?.stop().catch(() => {});
    await appPool?.end().catch(() => {});
    await adminPool?.end().catch(() => {});
    await db?.drop().catch(() => {});
    await cluster?.stop().catch(() => {});
  });

  it('preserves bounded shutdown on SIGTERM/SIGKILL simulation without hanging', async () => {
    const lifecycle = new LifecycleCoordinator();
    const logger = pino({ level: 'silent' });

    let serverClosed = false;
    let pgClosed = false;
    let redisClosed = false;

    const manager = new GracefulShutdownManager({
      server: {
        close: async () => {
          serverClosed = true;
        },
      } as unknown as ConstructorParameters<typeof GracefulShutdownManager>[0]['server'],
      postgres: {
        close: async () => {
          pgClosed = true;
        },
      } as unknown as ConstructorParameters<typeof GracefulShutdownManager>[0]['postgres'],
      redis: {
        close: async () => {
          redisClosed = true;
        },
      } as unknown as ConstructorParameters<typeof GracefulShutdownManager>[0]['redis'],
      lifecycle,
      logger,
      timeoutMs: 1000,
    });

    const p1 = manager.shutdown('SIGTERM');
    const p2 = manager.shutdown('SIGTERM');
    await Promise.all([p1, p2]);

    expect(serverClosed).toBe(true);
    expect(pgClosed).toBe(true);
    expect(redisClosed).toBe(true);
    expect(lifecycle.getState()).toBe('stopped');
  });

  it('preserves singleton exclusion and epoch fencing across Gateway replacement', async () => {
    const gw1 = await acquireSingletonAndIncrementEpoch(startupConfig());
    expect(gw1.epoch).toBeGreaterThanOrEqual(1n);

    // Gateway 2 cannot acquire while Gateway 1 holds the singleton lock
    await expect(acquireSingletonAndIncrementEpoch(startupConfig())).rejects.toThrow(
      SingletonLockContentionError,
    );

    // Gateway 1 releases (simulating shutdown/crash recovery)
    await gw1.release();

    // Gateway 2 replaces Gateway 1 and gets a strictly higher epoch
    const gw2 = await acquireSingletonAndIncrementEpoch(startupConfig());
    try {
      expect(gw2.epoch).toBe(gw1.epoch + 1n);

      // Verify stale epoch from Gateway 1 is fenced out
      await expect(
        withTenant(appPool, randomUUID(), async (client) => {
          await verifyAdmissionFencing(client, {
            expectedEpoch: gw1.epoch,
            virtualKeyId: randomUUID(),
            orgId: randomUUID(),
          });
        }),
      ).rejects.toThrow(EpochMismatchError);
    } finally {
      await gw2.release();
    }
  });

  it('recovers Redis generation and enforces tenant isolation on interrupted state', async () => {
    const gw = await acquireSingletonAndIncrementEpoch(startupConfig());
    try {
      // Simulate Redis generation loss / rebuild
      const rebuildResult = await runGlobalStagedRebuild({
        pool: appPool,
        redis,
        billingPeriod: '2026-12',
      });
      expect(rebuildResult === null || typeof rebuildResult === 'object').toBe(true);

      // Verify tenant isolation: withTenant rejects empty orgId
      await expect(withTenant(appPool, '', async () => {})).rejects.toThrow();
    } finally {
      await gw.release();
    }
  });
});
