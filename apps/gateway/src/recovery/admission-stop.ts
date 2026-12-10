import type { Redis } from 'ioredis';
import type { LifecycleCoordinator } from '../lifecycle/state.js';
import {
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  RedisGateError,
} from '../redis/keys.js';
import {
  formatGlobalGeneration,
  inspectRedisRunId,
  parseGlobalGeneration,
  setGlobalAdmissionGate,
} from '../redis/safety.js';
import type { AccountingMetricsRegistry } from './metrics.js';

export type AdmissionStopReason =
  | 'REDIS_RUN_ID_MISMATCH'
  | 'MISSING_GENERATION'
  | 'MISSING_GATE'
  | 'REDIS_RESTART'
  | 'NOEVICTION_WRITE_FAILURE'
  | 'UNCERTAIN_LUA_MUTATION'
  | 'DETECTED_CORRUPTION'
  | 'BUDGET_DRIFT_DETECTED';

export interface AdmissionStopResult {
  reason: AdmissionStopReason;
  redisGateUpdated: boolean;
  lifecycleState: string;
}

export interface DrainOptions {
  getInFlightCount: () => number;
  timeoutMs: number;
  pollIntervalMs?: number;
}

export interface DrainResult {
  drained: boolean;
  remaining: number;
  durationMs: number;
}

/**
 * Transitions the gateway into fail-closed admission stop:
 * marks the global Redis admission gate as `recovering` (best-effort),
 * moves the local lifecycle coordinator to `draining`, and updates metrics.
 */
export async function triggerAdmissionStop(
  redis: Redis,
  lifecycle: LifecycleCoordinator,
  reason: AdmissionStopReason,
  metrics?: AccountingMetricsRegistry,
): Promise<AdmissionStopResult> {
  lifecycle.setDraining();
  metrics?.setAccountingGateState('global', 'recovering');
  metrics?.incrementRecoveryFailure(reason);

  let redisGateUpdated = false;
  try {
    await setGlobalAdmissionGate(redis, 'recovering');
    redisGateUpdated = true;
  } catch {
    // Redis may be unavailable during restart/OOM; local draining still enforces fail-closed.
  }

  return {
    reason,
    redisGateUpdated,
    lifecycleState: lifecycle.getState(),
  };
}

/**
 * Verifies global admission gate, generation, and Redis run_id.
 * Fails closed with `RedisGateError('RECOVERY_REQUIRED', ...)` on any mismatch or missing state.
 */
export async function checkAdmissionHealth(
  redis: Redis,
  expectedGatewayEpoch: number | bigint,
  expectedRunId?: string,
): Promise<{ runId: string; generation: string }> {
  const [gate, storedGeneration, currentRunId] = await Promise.all([
    redis.get(GLOBAL_ADMISSION_GATE_KEY),
    redis.get(GLOBAL_ADMISSION_GENERATION_KEY),
    inspectRedisRunId(redis),
  ]);

  if (gate !== 'ready') {
    const reason: AdmissionStopReason = gate === null ? 'MISSING_GATE' : 'REDIS_RESTART';
    throw new RedisGateError(
      'RECOVERY_REQUIRED',
      `[${reason}] Global admission gate is not ready (current: ${gate ?? 'missing'})`,
    );
  }

  if (!storedGeneration) {
    throw new RedisGateError(
      'RECOVERY_REQUIRED',
      '[MISSING_GENERATION] Global admission generation is missing',
    );
  }

  const parsed = parseGlobalGeneration(storedGeneration);
  if (!parsed) {
    throw new RedisGateError(
      'RECOVERY_REQUIRED',
      `[DETECTED_CORRUPTION] Malformed global admission generation: "${storedGeneration}"`,
    );
  }

  if (expectedRunId !== undefined && currentRunId !== expectedRunId) {
    throw new RedisGateError(
      'RECOVERY_REQUIRED',
      `[REDIS_RUN_ID_MISMATCH] Redis run_id changed (expected: ${expectedRunId}, actual: ${currentRunId})`,
    );
  }

  if (parsed.runId !== currentRunId) {
    throw new RedisGateError(
      'RECOVERY_REQUIRED',
      `[REDIS_RESTART] Stored generation run_id (${parsed.runId}) does not match current Redis run_id (${currentRunId})`,
    );
  }

  const expectedGeneration = formatGlobalGeneration(currentRunId, expectedGatewayEpoch);
  if (storedGeneration !== expectedGeneration) {
    throw new RedisGateError(
      'RECOVERY_REQUIRED',
      `[REDIS_RUN_ID_MISMATCH] Global admission generation mismatch (expected: ${expectedGeneration}, actual: ${storedGeneration})`,
    );
  }

  return { runId: currentRunId, generation: expectedGeneration };
}

/**
 * Classifies a Redis write or Lua execution error into an admission-stop reason.
 */
export function classifyRedisWriteError(err: unknown): AdmissionStopReason {
  const message = err instanceof Error ? err.message : String(err);
  if (message.includes('OOM') || message.toLowerCase().includes('noeviction')) {
    return 'NOEVICTION_WRITE_FAILURE';
  }
  if (message.includes('WRONGTYPE') || message.includes('ERR') || message.includes('NAN')) {
    return 'DETECTED_CORRUPTION';
  }
  return 'UNCERTAIN_LUA_MUTATION';
}

/**
 * Waits for in-flight requests to drain up to `timeoutMs`.
 */
export async function drainInFlightRequests(options: DrainOptions): Promise<DrainResult> {
  const pollIntervalMs = options.pollIntervalMs ?? 25;
  const start = Date.now();

  while (true) {
    const remaining = options.getInFlightCount();
    const durationMs = Date.now() - start;
    if (remaining <= 0) {
      return { drained: true, remaining: 0, durationMs };
    }
    if (durationMs >= options.timeoutMs) {
      return { drained: false, remaining, durationMs };
    }
    await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
  }
}
