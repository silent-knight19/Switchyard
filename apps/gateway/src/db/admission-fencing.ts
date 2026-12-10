import type pg from 'pg';
import { GATEWAY_EPOCH_XACT_LOCK_KEY, toPgBigintParam } from './advisory-locks.js';

export class EpochVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EpochVerificationError';
  }
}

export class EpochMismatchError extends Error {
  public readonly expectedEpoch: bigint;
  public readonly actualEpoch: bigint;

  constructor(expectedEpoch: bigint, actualEpoch: bigint) {
    super(
      `Gateway epoch mismatch: process=${expectedEpoch.toString()}, db=${actualEpoch.toString()}`,
    );
    this.name = 'EpochMismatchError';
    this.expectedEpoch = expectedEpoch;
    this.actualEpoch = actualEpoch;
  }
}

export class VirtualKeyNotFoundError extends Error {
  constructor(virtualKeyId: string) {
    super(`Virtual key ${virtualKeyId} not found or does not belong to tenant`);
    this.name = 'VirtualKeyNotFoundError';
  }
}

export class VirtualKeyRevokedError extends Error {
  public readonly code = 'KEY_REVOKED';

  constructor(virtualKeyId: string) {
    super(`Virtual key ${virtualKeyId} has been revoked`);
    this.name = 'VirtualKeyRevokedError';
  }
}

export interface AdmissionFencingParams {
  expectedEpoch: bigint;
  orgId: string;
  virtualKeyId: string;
}

export interface VerifiedAdmissionKey {
  id: string;
  orgId: string;
  epoch: bigint;
}

/**
 * Executes steps 4a-4d of the mandatory provider-attempt admission sequence
 * inside an active `withTenant` transaction:
 * 1. Acquires the shared Gateway epoch transaction advisory lock.
 * 2. Re-reads `public.gateway_control.gateway_epoch` (id = 1) and verifies it
 *    matches `expectedEpoch`.
 * 3. Row-locks the virtual key (`FOR UPDATE`) and verifies it exists, belongs
 *    to `orgId`, and has `revoked_at IS NULL`.
 */
export async function verifyAdmissionFencing(
  client: Pick<pg.PoolClient, 'query'>,
  params: AdmissionFencingParams,
): Promise<VerifiedAdmissionKey> {
  await client.query('SELECT pg_catalog.pg_advisory_xact_lock_shared($1::bigint)', [
    toPgBigintParam(GATEWAY_EPOCH_XACT_LOCK_KEY),
  ]);

  const epochRes = await client.query<{ gateway_epoch: string | number | bigint }>(
    'SELECT gateway_epoch FROM public.gateway_control WHERE id = 1',
  );

  const rawEpoch = epochRes.rows[0]?.gateway_epoch;
  if (rawEpoch === undefined || rawEpoch === null) {
    throw new EpochVerificationError('Singleton row id=1 missing in public.gateway_control');
  }

  const actualEpoch = BigInt(rawEpoch);
  if (actualEpoch !== params.expectedEpoch) {
    throw new EpochMismatchError(params.expectedEpoch, actualEpoch);
  }

  const keyRes = await client.query<{
    id: string;
    org_id: string;
    revoked_at: Date | string | null;
  }>(
    `SELECT id, org_id, revoked_at
     FROM public.virtual_keys
     WHERE id = $1
     FOR UPDATE`,
    [params.virtualKeyId],
  );

  const keyRow = keyRes.rows[0];
  if (!keyRow || keyRow.org_id !== params.orgId) {
    throw new VirtualKeyNotFoundError(params.virtualKeyId);
  }

  if (keyRow.revoked_at !== null) {
    throw new VirtualKeyRevokedError(params.virtualKeyId);
  }

  return {
    id: keyRow.id,
    orgId: keyRow.org_id,
    epoch: actualEpoch,
  };
}
