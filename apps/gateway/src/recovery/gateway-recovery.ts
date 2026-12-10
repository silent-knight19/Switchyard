import type { Redis } from 'ioredis';
import { beginGlobalRecovery, inspectRedisRunId, parseGlobalGeneration } from '../redis/safety.js';
import {
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  GLOBAL_REBUILD_REQUEST_KEY,
  RedisGateError,
} from '../redis/keys.js';
import { drainInFlightRequests } from './admission-stop.js';
import { AccountingMetricsRegistry } from './metrics.js';

export class GatewayRecovery {
  readonly metrics = new AccountingMetricsRegistry();
  private readonly operations = new Set<AbortController>();
  private readonly timer: NodeJS.Timeout;
  private blocked = true;
  private recoveryRequested = false;
  private stopped = false;
  private monitor: Promise<void> | undefined;

  constructor(
    private readonly redis: Redis,
    private readonly epoch: bigint,
  ) {
    this.timer = setInterval(() => this.check(), 1000);
    this.timer.unref();
  }

  async track<T>(operation: (signal: AbortSignal) => Promise<T>, parent?: AbortSignal): Promise<T> {
    if (this.stopped || this.blocked) {
      throw new RedisGateError('RECOVERY_REQUIRED', 'Accounting admission is stopped');
    }
    const controller = new AbortController();
    this.operations.add(controller);
    try {
      return await operation(
        parent ? AbortSignal.any([parent, controller.signal]) : controller.signal,
      );
    } catch (error) {
      if (error instanceof RedisGateError) this.requestRecovery();
      throw error;
    } finally {
      this.operations.delete(controller);
    }
  }

  requestRecovery(): void {
    this.blocked = true;
    this.metrics.incrementRecoveryFailure('GATEWAY_ACCOUNTING_UNCERTAINTY');
    this.recoveryRequested = true;
    this.check();
  }

  stop(): void {
    this.stopped = true;
    clearInterval(this.timer);
    for (const controller of this.operations) controller.abort();
  }

  private check(): void {
    if (this.stopped || this.monitor) return;
    this.monitor = this.inspectAndRecover()
      .catch(() => {
        this.blocked = true;
        this.metrics.incrementRecoveryFailure('GATEWAY_RECOVERY_CHECK_FAILED');
        for (const controller of this.operations) controller.abort();
      })
      .finally(() => {
        this.monitor = undefined;
      });
  }

  private async inspectAndRecover(): Promise<void> {
    const [[gate, generation, request], runId] = await Promise.all([
      this.redis.mget(
        GLOBAL_ADMISSION_GATE_KEY,
        GLOBAL_ADMISSION_GENERATION_KEY,
        GLOBAL_REBUILD_REQUEST_KEY,
      ),
      inspectRedisRunId(this.redis),
    ]);
    if (this.stopped) return;
    const parsed = parseGlobalGeneration(generation ?? null);
    const matches = parsed?.runId === runId && parsed.gatewayEpoch === this.epoch.toString();
    if (!this.recoveryRequested && matches && gate === 'ready') {
      this.blocked = false;
      this.metrics.setAccountingGateState('global', 'ready');
      return;
    }
    this.blocked = true;
    this.metrics.setAccountingGateState('global', 'recovering');
    if (!this.recoveryRequested && matches && gate === 'recovering' && request) return;

    for (const controller of this.operations) controller.abort();
    await this.redis.mset(GLOBAL_ADMISSION_GATE_KEY, 'recovering', GLOBAL_REBUILD_REQUEST_KEY, '');
    const drain = await drainInFlightRequests({
      getInFlightCount: () => this.operations.size,
      timeoutMs: 5_000,
    });
    if (drain.drained && !this.stopped) {
      await beginGlobalRecovery(this.redis, this.epoch);
      this.recoveryRequested = false;
    }
  }
}
