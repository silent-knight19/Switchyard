import path from 'node:path';
import { Worker } from 'node:worker_threads';
import {
  EMBEDDING_MODEL_MANIFEST,
  resolveModelDir,
  verifyModelFiles,
} from './embedding-model-manifest.js';

export interface EmbeddingPoolOptions {
  modelDir?: string;
  workerCount?: number;
  maxQueueSize?: number;
  maxInputChars?: number;
  maxTokens?: number;
  defaultDeadlineMs?: number;
  maxRestarts?: number;
}

export interface EmbedOptions {
  signal?: AbortSignal;
  deadlineMs?: number;
}

export type EmbeddingErrorCode =
  | 'BACKPRESSURE'
  | 'DEADLINE_EXCEEDED'
  | 'ABORTED'
  | 'INPUT_TOO_LONG'
  | 'SHUTTING_DOWN'
  | 'WORKER_FAILED';

export class EmbeddingPoolError extends Error {
  readonly code: EmbeddingErrorCode;

  constructor(code: EmbeddingErrorCode, message: string) {
    super(message);
    this.name = 'EmbeddingPoolError';
    this.code = code;
  }
}

interface QueuedTask {
  id: number;
  text: string;
  deadlineMs: number;
  signal?: AbortSignal | undefined;
  resolve: (value: Float32Array | null) => void;
  reject: (reason: unknown) => void;
  timer?: ReturnType<typeof setTimeout> | undefined;
  abortListener?: (() => void) | undefined;
  settled: boolean;
}

interface WorkerSlot {
  worker: Worker;
  busy: boolean;
  ready: boolean;
  currentTask: QueuedTask | null;
}

type WorkerMessage =
  | { type: 'ready' }
  | { type: 'init_error'; error: string }
  | { type: 'result'; id: number; ok: true; embedding: Float32Array }
  | { type: 'result'; id: number; ok: false; error: string };

export class EmbeddingPool {
  private readonly modelDir: string;
  private readonly workerCount: number;
  private readonly maxQueueSize: number;
  private readonly maxInputChars: number;
  private readonly maxTokens: number;
  private readonly defaultDeadlineMs: number;
  private readonly maxRestarts: number;

  private slots: WorkerSlot[] = [];
  private queue: QueuedTask[] = [];
  private nextTaskId = 1;
  private restartCount = 0;
  private available = false;
  private initialized = false;
  private shuttingDown = false;
  private initPromise: Promise<boolean> | null = null;

  constructor(options: EmbeddingPoolOptions = {}) {
    this.modelDir = resolveModelDir(options.modelDir);
    this.workerCount = Math.max(1, options.workerCount ?? 2);
    this.maxQueueSize = Math.max(1, options.maxQueueSize ?? 64);
    this.maxInputChars = Math.max(1, options.maxInputChars ?? 16_000);
    this.maxTokens = Math.max(1, options.maxTokens ?? EMBEDDING_MODEL_MANIFEST.maxTokens);
    this.defaultDeadlineMs = Math.max(10, options.defaultDeadlineMs ?? 5_000);
    this.maxRestarts = Math.max(0, options.maxRestarts ?? 3);
  }

  isAvailable(): boolean {
    return this.available && !this.shuttingDown;
  }

  getQueueDepth(): number {
    return this.queue.length;
  }

  async init(): Promise<boolean> {
    if (this.initialized) return this.available;
    if (this.initPromise) return this.initPromise;

    this.initPromise = (async () => {
      if (this.shuttingDown) {
        this.available = false;
        this.initialized = true;
        return false;
      }

      const verification = await verifyModelFiles(this.modelDir);
      if (!verification.ok) {
        this.available = false;
        this.initialized = true;
        return false;
      }

      try {
        const spawns = Array.from({ length: this.workerCount }, () => this.spawnWorker());
        await Promise.all(spawns);
        this.available = true;
        this.initialized = true;
        return true;
      } catch {
        await this.terminateAllWorkers();
        this.available = false;
        this.initialized = true;
        return false;
      }
    })();

    return this.initPromise;
  }

  async embed(text: string, options: EmbedOptions = {}): Promise<Float32Array | null> {
    if (this.shuttingDown) {
      throw new EmbeddingPoolError('SHUTTING_DOWN', 'Embedding pool is shutting down');
    }

    if (!this.initialized) {
      await this.init();
    }

    if (!this.available) {
      return null;
    }

    if (options.signal?.aborted) {
      throw new EmbeddingPoolError('ABORTED', 'Embedding request was aborted');
    }

    if (text.length > this.maxInputChars) {
      throw new EmbeddingPoolError(
        'INPUT_TOO_LONG',
        `Input exceeds max length of ${this.maxInputChars} characters`,
      );
    }

    if (this.queue.length >= this.maxQueueSize) {
      throw new EmbeddingPoolError('BACKPRESSURE', 'Embedding queue is full');
    }

    const deadlineMs = options.deadlineMs ?? this.defaultDeadlineMs;

    return new Promise<Float32Array | null>((resolve, reject) => {
      const task: QueuedTask = {
        id: this.nextTaskId++,
        text,
        deadlineMs,
        signal: options.signal,
        resolve,
        reject,
        settled: false,
      };

      task.timer = setTimeout(() => {
        this.settleTaskError(
          task,
          new EmbeddingPoolError('DEADLINE_EXCEEDED', `Embedding exceeded ${deadlineMs}ms deadline`),
        );
      }, deadlineMs);

      if (options.signal) {
        const onAbort = () => {
          this.settleTaskError(
            task,
            new EmbeddingPoolError('ABORTED', 'Embedding request was aborted'),
          );
        };
        task.abortListener = onAbort;
        options.signal.addEventListener('abort', onAbort, { once: true });
      }

      this.queue.push(task);
      this.dispatch();
    });
  }

  async shutdown(): Promise<void> {
    this.shuttingDown = true;
    this.available = false;

    while (this.queue.length > 0) {
      const task = this.queue.shift()!;
      this.settleTaskError(
        task,
        new EmbeddingPoolError('SHUTTING_DOWN', 'Embedding pool is shutting down'),
      );
    }

    for (const slot of this.slots) {
      if (slot.currentTask) {
        const task = slot.currentTask;
        slot.currentTask = null;
        this.settleTaskError(
          task,
          new EmbeddingPoolError('SHUTTING_DOWN', 'Embedding pool is shutting down'),
        );
      }
    }

    await this.terminateAllWorkers();
  }

  private async terminateAllWorkers(): Promise<void> {
    const workers = this.slots.map((s) => s.worker);
    this.slots = [];
    await Promise.allSettled(
      workers.map(
        (w) =>
          new Promise<void>((resolve) => {
            const timer = setTimeout(() => {
              void w.terminate().finally(resolve);
            }, 2000);
            w.once('exit', () => {
              clearTimeout(timer);
              resolve();
            });
            w.postMessage({ type: 'shutdown' });
          }),
      ),
    );
  }

  private spawnWorker(): Promise<WorkerSlot> {
    return new Promise<WorkerSlot>((resolve, reject) => {
      const isTs = __filename.endsWith('.ts');
      const workerPath = path.join(
        __dirname,
        isTs ? 'embedding-worker.ts' : 'embedding-worker.js',
      );

      const worker = new Worker(workerPath, {
        workerData: {
          modelDir: this.modelDir,
          dimensions: EMBEDDING_MODEL_MANIFEST.dimensions,
          maxTokens: this.maxTokens,
        },
        ...(isTs ? { execArgv: ['--experimental-strip-types'] } : {}),
      });

      const slot: WorkerSlot = {
        worker,
        busy: false,
        ready: false,
        currentTask: null,
      };

      let initSettled = false;

      worker.on('message', (msg: WorkerMessage) => {
        if (msg.type === 'ready') {
          slot.ready = true;
          if (!initSettled) {
            initSettled = true;
            this.slots.push(slot);
            resolve(slot);
            this.dispatch();
          }
          return;
        }

        if (msg.type === 'init_error') {
          if (!initSettled) {
            initSettled = true;
            reject(new EmbeddingPoolError('WORKER_FAILED', msg.error));
          }
          return;
        }

        if (msg.type === 'result') {
          const task = slot.currentTask;
          slot.currentTask = null;
          slot.busy = false;

          if (task && task.id === msg.id && !task.settled) {
            if (msg.ok) {
              this.settleTaskSuccess(task, msg.embedding);
            } else {
              this.settleTaskError(
                task,
                new EmbeddingPoolError('WORKER_FAILED', msg.error),
              );
            }
          }

          this.dispatch();
        }
      });

      worker.on('error', (err: Error) => {
        if (!initSettled) {
          initSettled = true;
          reject(err);
          return;
        }
        this.handleWorkerExit(slot, err.message);
      });

      worker.on('exit', (code) => {
        if (!initSettled) {
          initSettled = true;
          reject(new Error(`Embedding worker exited during init with code ${code}`));
          return;
        }
        if (!this.shuttingDown) {
          this.handleWorkerExit(slot, `Embedding worker exited with code ${code}`);
        }
      });
    });
  }

  private handleWorkerExit(slot: WorkerSlot, reason: string): void {
    const idx = this.slots.indexOf(slot);
    if (idx !== -1) {
      this.slots.splice(idx, 1);
    }

    if (slot.currentTask) {
      const task = slot.currentTask;
      slot.currentTask = null;
      this.settleTaskError(task, new EmbeddingPoolError('WORKER_FAILED', reason));
    }

    if (!this.shuttingDown && this.restartCount < this.maxRestarts) {
      this.restartCount += 1;
      void this.spawnWorker().catch(() => {
        if (this.slots.length === 0) {
          this.available = false;
        }
      });
    } else if (this.slots.length === 0) {
      this.available = false;
    }
  }

  private dispatch(): void {
    if (this.shuttingDown || !this.available) return;

    for (const slot of this.slots) {
      if (slot.busy || !slot.ready) continue;

      while (this.queue.length > 0) {
        const next = this.queue.shift()!;
        if (next.settled) continue;

        slot.busy = true;
        slot.currentTask = next;
        slot.worker.postMessage({
          id: next.id,
          text: next.text,
          maxTokens: this.maxTokens,
        });
        break;
      }
    }
  }

  private cleanupTask(task: QueuedTask): void {
    if (task.timer) {
      clearTimeout(task.timer);
      task.timer = undefined;
    }
    if (task.signal && task.abortListener) {
      task.signal.removeEventListener('abort', task.abortListener);
      task.abortListener = undefined;
    }
    const qIdx = this.queue.indexOf(task);
    if (qIdx !== -1) {
      this.queue.splice(qIdx, 1);
    }
  }

  private settleTaskSuccess(task: QueuedTask, embedding: Float32Array): void {
    if (task.settled) return;
    task.settled = true;
    this.cleanupTask(task);
    task.resolve(embedding);
  }

  private settleTaskError(task: QueuedTask, error: unknown): void {
    if (task.settled) return;
    task.settled = true;
    this.cleanupTask(task);
    task.reject(error);
  }
}
