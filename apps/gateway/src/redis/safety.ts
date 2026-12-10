import { randomUUID } from 'node:crypto';
import type { Redis } from 'ioredis';
import type { RedisClient } from '../infrastructure/redis.js';
import {
  type AdmissionGateState,
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  GLOBAL_REBUILD_REQUEST_KEY,
  RedisGateError,
} from './keys.js';

export interface RedisSafetyCheckResult {
  ok: boolean;
  runId?: string | undefined;
  policy?: string | undefined;
  code?: string | undefined;
  error?: string | undefined;
}

export function formatGlobalGeneration(runId: string, gatewayEpoch: number | bigint): string {
  const trimmed = runId.trim();
  if (trimmed.length === 0 || trimmed.includes('|')) {
    throw new Error(`Invalid Redis run_id: "${runId}"`);
  }
  return `${trimmed}|${gatewayEpoch.toString()}`;
}

export function parseGlobalGeneration(
  value: string | null,
): { runId: string; gatewayEpoch: string } | null {
  if (!value) return null;
  const idx = value.indexOf('|');
  if (idx <= 0 || idx === value.length - 1) return null;
  return {
    runId: value.slice(0, idx),
    gatewayEpoch: value.slice(idx + 1),
  };
}

/**
 * Inspects Redis `INFO server` and extracts `run_id`.
 */
export async function inspectRedisRunId(redis: Redis): Promise<string> {
  const info = await redis.info('server');
  const match = info.match(/run_id:([^\r\n]+)/);
  const runId = match?.[1]?.trim();
  if (!runId) {
    throw new RedisGateError(
      'RECOVERY_REQUIRED',
      'Redis INFO server did not return a valid run_id',
    );
  }
  return runId;
}

/**
 * Verifies Redis readiness (ping, noeviction, AOF), ACL restrictions, and run_id availability.
 */
export async function verifyRedisSafety(
  client: RedisClient,
  timeoutMs = 2000,
): Promise<RedisSafetyCheckResult> {
  const readiness = await client.checkReadiness(timeoutMs);
  if (!readiness.ok) {
    return {
      ok: false,
      policy: readiness.policy,
      code: readiness.code,
      error: readiness.error,
    };
  }

  const acl = await client.verifyAclRestrictions(timeoutMs);
  if (!acl.ok) {
    return {
      ok: false,
      policy: readiness.policy,
      code: acl.code,
      error: acl.error,
    };
  }

  try {
    const runId = await inspectRedisRunId(client.redis);
    return { ok: true, runId, policy: readiness.policy };
  } catch (err: unknown) {
    return {
      ok: false,
      policy: readiness.policy,
      code: 'MISSING_RUN_ID',
      error: err instanceof Error ? err.message : 'Failed to inspect Redis run_id',
    };
  }
}

export async function beginGlobalRecovery(redis: Redis, gatewayEpoch: bigint): Promise<string> {
  const generation = formatGlobalGeneration(await inspectRedisRunId(redis), gatewayEpoch);
  await redis.mset(
    GLOBAL_ADMISSION_GATE_KEY,
    'recovering',
    GLOBAL_ADMISSION_GENERATION_KEY,
    generation,
    GLOBAL_REBUILD_REQUEST_KEY,
    randomUUID(),
  );
  return generation;
}

export function assertNotFenced(isFenced: boolean): void {
  if (isFenced) {
    throw new RedisGateError('FENCED', 'Gateway process is fenced; admission is rejected');
  }
}

export async function getGlobalAdmissionGate(redis: Redis): Promise<AdmissionGateState | null> {
  const val = await redis.get(GLOBAL_ADMISSION_GATE_KEY);
  if (val === 'ready' || val === 'recovering') return val;
  return null;
}

export async function setGlobalAdmissionGate(
  redis: Redis,
  state: AdmissionGateState,
): Promise<void> {
  await redis.set(GLOBAL_ADMISSION_GATE_KEY, state);
}

export async function publishGlobalGeneration(
  redis: Redis,
  runId: string,
  gatewayEpoch: number | bigint,
): Promise<string> {
  const generation = formatGlobalGeneration(runId, gatewayEpoch);
  await redis.set(GLOBAL_ADMISSION_GENERATION_KEY, generation);
  return generation;
}

/**
 * Verifies that the global admission gate is `ready` and that the current Redis `run_id`
 * and Gateway epoch match `gateway:admission_generation`. Fails closed with `RECOVERY_REQUIRED`.
 */
export async function verifyGlobalAdmissionState(
  redis: Redis,
  expectedGatewayEpoch: number | bigint,
): Promise<{ runId: string; generation: string }> {
  const [[gate, storedGeneration], currentRunId] = await Promise.all([
    redis.mget(GLOBAL_ADMISSION_GATE_KEY, GLOBAL_ADMISSION_GENERATION_KEY),
    inspectRedisRunId(redis),
  ]);

  if (gate !== 'ready') {
    throw new RedisGateError(
      'RECOVERY_REQUIRED',
      `Global admission gate is not ready (current: ${gate ?? 'missing'})`,
    );
  }

  const expectedGeneration = formatGlobalGeneration(currentRunId, expectedGatewayEpoch);
  if (storedGeneration !== expectedGeneration) {
    throw new RedisGateError(
      'RECOVERY_REQUIRED',
      `Global admission generation mismatch (expected: ${expectedGeneration}, actual: ${storedGeneration ?? 'missing'})`,
    );
  }

  return { runId: currentRunId, generation: expectedGeneration };
}
