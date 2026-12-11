import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { EmbeddingPool, EmbeddingPoolError } from './embedding-pool.js';

const REPO_ROOT = path.resolve(process.cwd(), '../..');
const MODEL_DIR = path.join(REPO_ROOT, '.cache/models/all-MiniLM-L6-v2');

describe('EmbeddingPool', () => {
  const pools: EmbeddingPool[] = [];

  afterEach(async () => {
    while (pools.length > 0) {
      const pool = pools.pop()!;
      await pool.shutdown();
    }
  });

  it('bypasses gracefully when model directory is missing', async () => {
    const pool = new EmbeddingPool({
      modelDir: path.join(REPO_ROOT, '.cache/models/non-existent-model'),
    });
    pools.push(pool);

    const available = await pool.init();
    expect(available).toBe(false);
    expect(pool.isAvailable()).toBe(false);

    const result = await pool.embed('hello world');
    expect(result).toBeNull();
  });

  it('produces 384-dim finite L2-normalized embeddings', async () => {
    const pool = new EmbeddingPool({
      modelDir: MODEL_DIR,
      workerCount: 1,
    });
    pools.push(pool);

    const available = await pool.init();
    expect(available).toBe(true);
    expect(pool.isAvailable()).toBe(true);

    const vec = await pool.embed('What is the capital of France?');
    expect(vec).toBeInstanceOf(Float32Array);
    expect(vec!.length).toBe(384);

    let normSq = 0;
    for (let i = 0; i < vec!.length; i++) {
      expect(Number.isFinite(vec![i])).toBe(true);
      normSq += vec![i]! * vec![i]!;
    }
    expect(Math.sqrt(normSq)).toBeCloseTo(1.0, 4);
  });

  it('rejects with BACKPRESSURE when queue is full', async () => {
    const pool = new EmbeddingPool({
      modelDir: MODEL_DIR,
      workerCount: 1,
      maxQueueSize: 1,
      defaultDeadlineMs: 10_000,
    });
    pools.push(pool);

    await pool.init();

    const p1 = pool.embed('first prompt');
    const p2 = pool.embed('second prompt');
    const p3 = pool.embed('third prompt');

    await expect(p3).rejects.toMatchObject({
      name: 'EmbeddingPoolError',
      code: 'BACKPRESSURE',
    });

    await Promise.allSettled([p1, p2]);
  });

  it('rejects with DEADLINE_EXCEEDED when task times out', async () => {
    const pool = new EmbeddingPool({
      modelDir: MODEL_DIR,
      workerCount: 1,
      defaultDeadlineMs: 1,
    });
    pools.push(pool);

    await pool.init();

    await expect(
      pool.embed('a'.repeat(500), { deadlineMs: 1 }),
    ).rejects.toMatchObject({
      name: 'EmbeddingPoolError',
      code: 'DEADLINE_EXCEEDED',
    });
  });

  it('rejects with ABORTED when AbortSignal is triggered and INPUT_TOO_LONG for oversized input', async () => {
    const pool = new EmbeddingPool({
      modelDir: MODEL_DIR,
      workerCount: 1,
      maxInputChars: 50,
    });
    pools.push(pool);

    await pool.init();

    const controller = new AbortController();
    controller.abort();

    await expect(
      pool.embed('hello', { signal: controller.signal }),
    ).rejects.toMatchObject({
      name: 'EmbeddingPoolError',
      code: 'ABORTED',
    });

    await expect(pool.embed('x'.repeat(51))).rejects.toBeInstanceOf(
      EmbeddingPoolError,
    );
  });

  it('rejects new requests after shutdown', async () => {
    const pool = new EmbeddingPool({
      modelDir: MODEL_DIR,
      workerCount: 1,
    });
    pools.push(pool);

    await pool.init();
    await pool.shutdown();

    expect(pool.isAvailable()).toBe(false);
    await expect(pool.embed('after shutdown')).rejects.toMatchObject({
      name: 'EmbeddingPoolError',
      code: 'SHUTTING_DOWN',
    });
  });
});
