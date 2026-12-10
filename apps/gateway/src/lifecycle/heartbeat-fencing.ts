export class GatewayFencedError extends Error {
  public readonly reason: string;

  constructor(reason: string) {
    super(`Gateway is fenced: ${reason}`);
    this.name = 'GatewayFencedError';
    this.reason = reason;
  }
}

export class AttemptDeadlineElapsedError extends Error {
  constructor(hardDeadlineAt: Date, now: Date) {
    super(
      `Attempt hard deadline elapsed: deadline=${hardDeadlineAt.toISOString()}, now=${now.toISOString()}`,
    );
    this.name = 'AttemptDeadlineElapsedError';
  }
}

export interface HeartbeatClient {
  query(sql: string): Promise<unknown>;
  on(event: 'error' | 'end', listener: (...args: unknown[]) => void): unknown;
  off(event: 'error' | 'end', listener: (...args: unknown[]) => void): unknown;
}

export interface HeartbeatFencingOptions {
  client: HeartbeatClient;
  intervalMs?: number;
  timeoutMs?: number;
  verifyLock?: () => Promise<void>;
  onFenced?: (reason: string) => void;
}

/**
 * Monitors the dedicated `gateway_startup` connection with a bounded heartbeat
 * and connection-loss listeners. Transitions to a monotonic `isFenced` state
 * on failure, aborts all registered active streams, and notifies the supervisor.
 */
export class HeartbeatFencingManager {
  private fenced = false;
  private reason: string | null = null;
  private stopped = false;
  private timer: NodeJS.Timeout | null = null;
  private inFlight = false;
  private readonly activeStreams = new Set<AbortController>();
  private readonly intervalMs: number;
  private readonly timeoutMs: number;

  private readonly handleClientError = (err: unknown): void => {
    const msg = err instanceof Error ? err.message : String(err);
    this.triggerFence(`Startup connection error: ${msg}`);
  };

  private readonly handleClientEnd = (): void => {
    this.triggerFence('Startup connection ended unexpectedly');
  };

  constructor(private readonly options: HeartbeatFencingOptions) {
    this.intervalMs = options.intervalMs ?? 2000;
    this.timeoutMs = options.timeoutMs ?? 2000;
  }

  public start(): void {
    if (this.stopped || this.timer) {
      return;
    }

    this.options.client.on('error', this.handleClientError);
    this.options.client.on('end', this.handleClientEnd);

    this.timer = setInterval(() => {
      void this.runHeartbeatTick();
    }, this.intervalMs);
    this.timer.unref();
  }

  public stop(): void {
    if (this.stopped) {
      return;
    }
    this.stopped = true;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.options.client.off('error', this.handleClientError);
    this.options.client.off('end', this.handleClientEnd);
  }

  public isFenced(): boolean {
    return this.fenced;
  }

  public getFencedReason(): string | null {
    return this.reason;
  }

  public registerActiveStream(controller: AbortController): () => void {
    if (this.fenced) {
      controller.abort(new GatewayFencedError(this.reason ?? 'Gateway fenced'));
      return () => {};
    }
    this.activeStreams.add(controller);
    return () => {
      this.activeStreams.delete(controller);
    };
  }

  public triggerFence(reason: string): void {
    if (this.fenced) {
      return;
    }
    this.fenced = true;
    this.reason = reason;
    this.stop();

    const fenceError = new GatewayFencedError(reason);
    for (const controller of this.activeStreams) {
      controller.abort(fenceError);
    }
    this.activeStreams.clear();

    this.options.onFenced?.(reason);
  }

  public async runHeartbeatTick(): Promise<boolean> {
    if (this.stopped || this.fenced || this.inFlight) {
      return !this.fenced;
    }
    this.inFlight = true;

    let timeoutHandle: NodeJS.Timeout | null = null;
    try {
      const timeoutPromise = new Promise<never>((_, reject) => {
        timeoutHandle = setTimeout(() => {
          reject(new Error(`Heartbeat timed out after ${this.timeoutMs}ms`));
        }, this.timeoutMs);
        timeoutHandle.unref();
      });

      await Promise.race([
        this.options.verifyLock?.() ?? this.options.client.query('SELECT 1'),
        timeoutPromise,
      ]);
      return true;
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      this.triggerFence(`Heartbeat failed: ${msg}`);
      return false;
    } finally {
      if (timeoutHandle) {
        clearTimeout(timeoutHandle);
      }
      this.inFlight = false;
    }
  }
}

export interface PreDispatchCheckParams {
  fencing: Pick<HeartbeatFencingManager, 'isFenced' | 'getFencedReason'>;
  hardDeadlineAt: Date;
  now?: Date;
}

/**
 * Verifies immediately before upstream provider dispatch that the Gateway
 * process is not fenced and the attempt hard deadline has not elapsed.
 */
export function assertPreDispatchEligible(params: PreDispatchCheckParams): void {
  if (params.fencing.isFenced()) {
    throw new GatewayFencedError(params.fencing.getFencedReason() ?? 'Process fenced');
  }
  const now = params.now ?? new Date();
  if (now.getTime() >= params.hardDeadlineAt.getTime()) {
    throw new AttemptDeadlineElapsedError(params.hardDeadlineAt, now);
  }
}
