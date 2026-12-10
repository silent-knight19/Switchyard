import pg from 'pg';
import {
  GATEWAY_EPOCH_XACT_LOCK_KEY,
  GATEWAY_SINGLETON_SESSION_LOCK_KEY,
  toPgBigintParam,
} from '../db/advisory-locks.js';

export class SingletonLockContentionError extends Error {
  constructor(message = 'Another Gateway instance already holds the singleton advisory lock') {
    super(message);
    this.name = 'SingletonLockContentionError';
  }
}

export class EpochInitializationError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, { cause: options?.cause });
    this.name = 'EpochInitializationError';
  }
}

export interface SingletonStartupConfig {
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  connectionTimeoutMillis?: number;
  statementTimeoutMs?: number;
  keepAliveInitialDelayMillis?: number;
}

export interface GatewaySingletonSession {
  readonly epoch: bigint;
  readonly client: pg.Client;
  verifyLock(): Promise<void>;
  release(): Promise<void>;
}

/**
 * Acquires the lifetime session-level Gateway singleton advisory lock on a
 * dedicated `gateway_startup` connection, then acquires the exclusive epoch
 * transaction lock and durably increments `public.gateway_control.gateway_epoch`.
 *
 * Fails closed on lock contention, missing singleton control row, or any DB error.
 */
export async function acquireSingletonAndIncrementEpoch(
  config: SingletonStartupConfig,
): Promise<GatewaySingletonSession> {
  const client = new pg.Client({
    host: config.host,
    port: config.port,
    database: config.database,
    user: config.user,
    password: config.password,
    connectionTimeoutMillis: config.connectionTimeoutMillis ?? 5000,
    statement_timeout: config.statementTimeoutMs ?? 5000,
    keepAlive: true,
    keepAliveInitialDelayMillis: config.keepAliveInitialDelayMillis ?? 2000,
  });

  // Heartbeat listeners own fencing while the connection is live. Keep an error
  // listener in place across setup and teardown so a socket error cannot escape.
  client.on('error', () => {});

  let inTransaction = false;

  try {
    await client.connect();

    const lockRes = await client.query<{ acquired: boolean }>(
      'SELECT pg_catalog.pg_try_advisory_lock($1::bigint) AS acquired',
      [toPgBigintParam(GATEWAY_SINGLETON_SESSION_LOCK_KEY)],
    );

    if (lockRes.rows[0]?.acquired !== true) {
      throw new SingletonLockContentionError();
    }

    await client.query('BEGIN');
    inTransaction = true;

    await client.query('SELECT pg_catalog.pg_advisory_xact_lock($1::bigint)', [
      toPgBigintParam(GATEWAY_EPOCH_XACT_LOCK_KEY),
    ]);

    const epochRes = await client.query<{ gateway_epoch: string | number | bigint }>(
      `UPDATE public.gateway_control
       SET gateway_epoch = gateway_epoch + 1
       WHERE id = 1
       RETURNING gateway_epoch`,
    );

    const rawEpoch = epochRes.rows[0]?.gateway_epoch;
    if (rawEpoch === undefined || rawEpoch === null) {
      throw new EpochInitializationError('Singleton row id=1 missing in public.gateway_control');
    }

    const epoch = BigInt(rawEpoch);
    if (epoch <= 0n) {
      throw new EpochInitializationError(`Invalid incremented gateway_epoch: ${epoch.toString()}`);
    }

    await client.query('COMMIT');
    inTransaction = false;

    let released = false;
    return {
      epoch,
      client,
      async verifyLock(): Promise<void> {
        const result = await client.query<{ held: boolean }>(
          `SELECT EXISTS (
             SELECT 1 FROM pg_catalog.pg_locks
             WHERE locktype = 'advisory'
               AND pid = pg_catalog.pg_backend_pid()
               AND database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
               AND classid = ($1::bigint >> 32)::oid
               AND objid = ($1::bigint & 4294967295)::oid
               AND objsubid = 1
               AND mode = 'ExclusiveLock'
               AND granted
           ) AS held`,
          [toPgBigintParam(GATEWAY_SINGLETON_SESSION_LOCK_KEY)],
        );
        if (result.rows[0]?.held !== true) {
          throw new Error('Gateway singleton advisory lock was lost');
        }
      },
      async release(): Promise<void> {
        if (released) {
          return;
        }
        released = true;
        await client.end();
      },
    };
  } catch (err: unknown) {
    if (inTransaction) {
      await client.query('ROLLBACK').catch(() => {});
    }
    await client.end().catch(() => {});

    if (err instanceof SingletonLockContentionError || err instanceof EpochInitializationError) {
      throw err;
    }
    throw new EpochInitializationError('Failed to initialize Gateway singleton and epoch', {
      cause: err,
    });
  }
}
