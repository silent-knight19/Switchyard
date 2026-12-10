import { runGlobalStagedRebuild } from '../recovery/global-rebuild.js';
import { AccountingMetricsRegistry } from '../recovery/metrics.js';
import { Queue } from 'bullmq';
import { Redis } from 'ioredis';
import { setTimeout as delay } from 'node:timers/promises';
import { withTenant } from '../db/tenant.js';
import { getWorkerLogger } from '../logging/index.js';
import { sweepOrphanPendingSettlements } from './orphan-sweeper.js';
import {
  ATTEMPT_PERSISTENCE_QUEUE_NAME,
  createAttemptPersistenceWorker,
  type AttemptPersistencePayload,
  type AttemptPersistenceResult,
} from './persistence-worker.js';
import { recoverTimedOutAttempts } from './timeout-recovery.js';
import { runTraceRetentionSweep } from './trace-retention.js';
import type { WorkerContext } from './worker.js';

export async function startLedgerRuntime({
  config,
  pgPool,
}: Pick<WorkerContext, 'config' | 'pgPool'>): Promise<() => Promise<void>> {
  const logger = getWorkerLogger();
  const connection = {
    host: config.REDIS_HOST,
    port: config.REDIS_PORT,
    username: config.REDIS_USER,
    password: config.REDIS_PASSWORD,
    ...(config.REDIS_TLS ? { tls: {} } : {}),
    connectTimeout: config.WORKER_PROBE_TIMEOUT_MS,
    maxRetriesPerRequest: null,
  };
  const redis = new Redis({
    ...connection,
    maxRetriesPerRequest: 1,
    commandTimeout: config.WORKER_PROBE_TIMEOUT_MS,
  });
  const queue = new Queue<AttemptPersistencePayload, AttemptPersistenceResult>(
    ATTEMPT_PERSISTENCE_QUEUE_NAME,
    { connection },
  );
  const worker = createAttemptPersistenceWorker({ connection, pgPool, redis });
  redis.on('error', () => logger.warn('Redis accounting connection unavailable'));
  queue.on('error', () => logger.warn('Attempt persistence queue unavailable'));
  worker.on('error', () => logger.warn('Attempt persistence worker unavailable'));

  const abort = new AbortController();
  let orgCursor: string | null = null;
  const metrics = new AccountingMetricsRegistry();

  async function runMaintenance() {
    const recovered = await runGlobalStagedRebuild({
      pool: pgPool,
      redis,
      billingPeriod: new Date().toISOString().slice(0, 7),
      metrics,
    });
    if (recovered) return;
    const organizations = await pgPool.query<{ org_id: string }>(
      'SELECT org_id FROM app_private.list_active_org_ids($1, 1)',
      [orgCursor],
    );
    const orgId = organizations.rows[0]?.org_id;
    orgCursor = orgId ?? null;
    if (!orgId || abort.signal.aborted) return;

    const periods = await withTenant(pgPool, orgId, (client) =>
      client.query<{ billing_period: string }>(
        `SELECT DISTINCT billing_period FROM public.provider_attempts
          WHERE org_id = $1
          ORDER BY billing_period DESC LIMIT 12`,
        [orgId],
      ),
    );
    let oldestPendingAgeMs = 0;
    for (const { billing_period: billingPeriod } of periods.rows) {
      let cursor = '0';
      do {
        if (abort.signal.aborted) return;
        const page = await sweepOrphanPendingSettlements(pgPool, redis, queue, {
          orgId,
          billingPeriod,
          cursor,
        });
        cursor = page.cursor;
        oldestPendingAgeMs = Math.max(oldestPendingAgeMs, page.oldestPendingAgeMs);
      } while (cursor !== '0');
    }
    metrics.recordPendingSettlementAgeMs(oldestPendingAgeMs);
    if (!abort.signal.aborted) await recoverTimedOutAttempts(pgPool, redis, { orgId });
    if (!abort.signal.aborted) {
      await runTraceRetentionSweep({ pool: pgPool, orgIds: [orgId], maxBatchesPerOrg: 1 });
    }
  }

  async function close(force: boolean, maintenance?: Promise<void>) {
    abort.abort();
    const drained = await Promise.race([
      Promise.allSettled([maintenance, worker.close(force)]).then(() => true),
      delay(2000, false, { ref: false }),
    ]);
    redis.disconnect();

    // Redis can be paused with a blocking read or an unacknowledged QUIT.
    // Disconnect owned clients after allowing in-flight work a bounded drain.
    await Promise.race([
      Promise.allSettled([queue.disconnect(), ...(drained ? [] : [worker.disconnect()])]),
      delay(500, undefined, { ref: false }),
    ]);
  }

  try {
    await Promise.race([
      Promise.all([queue.waitUntilReady(), worker.waitUntilReady()]),
      delay(config.WORKER_PROBE_TIMEOUT_MS, undefined, { signal: abort.signal, ref: false }).then(
        () => {
          throw new Error('Ledger runtime readiness timed out');
        },
      ),
    ]);
  } catch (error) {
    await close(true);
    throw error;
  }

  const maintenance = (async () => {
    while (!abort.signal.aborted) {
      try {
        await runMaintenance();
      } catch {
        logger.warn('Ledger maintenance will retry');
      }
      await delay(250, undefined, { signal: abort.signal, ref: false }).catch(() => {});
    }
  })();
  return () => close(false, maintenance);
}
