import type { TenantClient } from '../db/tenant.js';
import { ACCOUNTING_REBUILD_LOCK_KEY, toPgBigintParam } from '../db/advisory-locks.js';

export async function guardLedgerWrite(client: TenantClient): Promise<void> {
  const { rows } = await client.query<{ locked: boolean }>(
    'SELECT pg_catalog.pg_try_advisory_xact_lock_shared($1::bigint) AS locked',
    [toPgBigintParam(ACCOUNTING_REBUILD_LOCK_KEY)],
  );
  if (!rows[0]?.locked) throw new Error('Accounting rebuild is in progress');
}
