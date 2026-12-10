/**
 * PostgreSQL Advisory Lock Key Registry (SW-2.2.1)
 *
 * Centralizes fixed, non-colliding 64-bit signed integer (`bigint`) advisory-lock
 * keys used by the Switchyard Gateway.
 *
 * Lock purposes:
 * 1. `GATEWAY_SINGLETON_SESSION_LOCK_KEY`:
 *    Session-level exclusive advisory lock (`pg_try_advisory_lock`) held on a
 *    dedicated `gateway_startup` connection for the lifetime of the single
 *    active Gateway process.
 * 2. `GATEWAY_EPOCH_XACT_LOCK_KEY`:
 *    Transaction-level shared/exclusive advisory lock (`pg_advisory_xact_lock_shared`
 *    during provider-attempt admission; `pg_advisory_xact_lock` during startup
 *    epoch increment) to serialize epoch transitions against in-flight admissions
 *    without requiring UPDATE privileges on `public.gateway_control`.
 */

const INT64_MIN = -(1n << 63n);
const INT64_MAX = (1n << 63n) - 1n;

/**
 * Fixed 64-bit key for the session-level exclusive Gateway singleton lock.
 * Namespace prefix `0x5357_0001` ("SW" + 0001) in high 32 bits, purpose ID `1` in low 32 bits.
 */
export const GATEWAY_SINGLETON_SESSION_LOCK_KEY = 0x5357_0001_0000_0001n;

/**
 * Fixed 64-bit key for the transaction-level shared/exclusive Gateway epoch fence lock.
 * Namespace prefix `0x5357_0001` ("SW" + 0001) in high 32 bits, purpose ID `2` in low 32 bits.
 */
export const GATEWAY_EPOCH_XACT_LOCK_KEY = 0x5357_0001_0000_0002n;

export const ACCOUNTING_REBUILD_LOCK_KEY = 0x5357_0001_0000_0003n;

export const GATEWAY_ADVISORY_LOCKS = {
  SINGLETON_SESSION: GATEWAY_SINGLETON_SESSION_LOCK_KEY,
  EPOCH_XACT: GATEWAY_EPOCH_XACT_LOCK_KEY,
  ACCOUNTING_REBUILD: ACCOUNTING_REBUILD_LOCK_KEY,
} as const;

export type GatewayAdvisoryLockName = keyof typeof GATEWAY_ADVISORY_LOCKS;

/**
 * Formats a 64-bit advisory lock key as a decimal string for `pg` `$1::bigint` binding.
 */
export function toPgBigintParam(key: bigint): string {
  if (key < INT64_MIN || key > INT64_MAX) {
    throw new RangeError(`Advisory lock key ${key} is outside signed 64-bit integer range`);
  }
  return key.toString(10);
}
