import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { EmbeddingPool } from '../apps/gateway/dist/cache/embedding-pool.js';
import { passesHardNegativeGuards } from '../apps/gateway/dist/cache/semantic-guards.js';

interface DatasetPair {
  pair_id: string;
  prompt_a: string;
  prompt_b: string;
  expected_reuse: boolean;
  category: string;
  rationale: string;
  dataset_version: string;
  split: 'dev' | 'held_out';
}

interface EvaluatedPair {
  pair: DatasetPair;
  similarity: number;
  guardPassed: boolean;
}

interface Metrics {
  threshold: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
}

function cosineSimilarity(a: Float32Array, b: Float32Array): number {
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i++) {
    const va = a[i]!;
    const vb = b[i]!;
    dot += va * vb;
    normA += va * va;
    normB += vb * vb;
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  return denom === 0 ? 0 : dot / denom;
}

function evaluateThreshold(items: EvaluatedPair[], threshold: number): Metrics {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  for (const item of items) {
    const predicted = item.guardPassed && item.similarity >= threshold;
    const expected = item.pair.expected_reuse;
    if (predicted && expected) tp++;
    else if (predicted && !expected) fp++;
    else if (!predicted && !expected) tn++;
    else fn++;
  }

  const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 0 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  const fpr = fp + tn === 0 ? 0 : fp / (fp + tn);

  return { threshold, tp, fp, tn, fn, precision, recall, f1, fpr };
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx]!;
}

async function main(): Promise<void> {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(__dirname, '..');
  const datasetPath = path.join(repoRoot, 'docs/calibration/semantic-cache-dataset.v1.jsonl');

  const lines = fs
    .readFileSync(datasetPath, 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  const pairs: DatasetPair[] = lines.map((l) => JSON.parse(l) as DatasetPair);
  const devPairs = pairs.filter((p) => p.split === 'dev');
  const heldOutPairs = pairs.filter((p) => p.split === 'held_out');

  const pool = new EmbeddingPool({ workerCount: 2, defaultDeadlineMs: 10_000 });
  const initOk = await pool.init();
  if (!initOk || !pool.isAvailable()) {
    await pool.shutdown();
    throw new Error(
      'EmbeddingPool failed to initialize. Run pnpm --filter @switchyard/gateway or download-embedding-model.mjs first.',
    );
  }

  const embeddingCache = new Map<string, Float32Array>();
  const latenciesMs: number[] = [];

  async function getEmbedding(text: string): Promise<Float32Array> {
    const cached = embeddingCache.get(text);
    if (cached) return cached;
    const t0 = performance.now();
    const emb = await pool.embed(text);
    const dt = performance.now() - t0;
    if (!emb) {
      throw new Error(`Null embedding returned for text: ${text.slice(0, 60)}`);
    }
    latenciesMs.push(dt);
    embeddingCache.set(text, emb);
    return emb;
  }

  async function evaluateSplit(splitPairs: DatasetPair[]): Promise<EvaluatedPair[]> {
    const results: EvaluatedPair[] = [];
    for (const pair of splitPairs) {
      const [embA, embB] = await Promise.all([
        getEmbedding(pair.prompt_a),
        getEmbedding(pair.prompt_b),
      ]);
      const similarity = cosineSimilarity(embA, embB);
      const guardPassed = passesHardNegativeGuards(pair.prompt_a, pair.prompt_b);
      results.push({ pair, similarity, guardPassed });
    }
    return results;
  }

  const devEval = await evaluateSplit(devPairs);
  const heldOutEval = await evaluateSplit(heldOutPairs);
  await pool.shutdown();

  // Sweep candidate thresholds on dev
  const thresholds: number[] = [];
  for (let t = 80; t <= 98; t++) {
    thresholds.push(t / 100);
  }
  const devSweep = thresholds.map((t) => evaluateThreshold(devEval, t));

  // Freeze best conservative threshold:
  // Prioritize lowest FPR (ideally 0), then highest F1, then lowest threshold (highest recall)
  const sortedCandidates = [...devSweep].sort((a, b) => {
    if (a.fpr !== b.fpr) return a.fpr - b.fpr;
    if (b.f1 !== a.f1) return b.f1 - a.f1;
    return a.threshold - b.threshold;
  });
  const frozenThreshold = sortedCandidates[0]!.threshold;
  const devAtFrozen = evaluateThreshold(devEval, frozenThreshold);
  const heldOutAtFrozen = evaluateThreshold(heldOutEval, frozenThreshold);

  // Hard-negative guard outcomes on held_out
  const heldOutNegatives = heldOutEval.filter((e) => !e.pair.expected_reuse);
  const heldOutPositives = heldOutEval.filter((e) => e.pair.expected_reuse);
  const negBlockedByGuard = heldOutNegatives.filter((e) => !e.guardPassed).length;
  const negPassedGuard = heldOutNegatives.filter((e) => e.guardPassed).length;
  const posBlockedByGuard = heldOutPositives.filter((e) => !e.guardPassed).length;

  // Latency stats
  const sortedLat = [...latenciesMs].sort((a, b) => a - b);
  const meanLat = sortedLat.reduce((acc, v) => acc + v, 0) / Math.max(1, sortedLat.length);

  const summary = {
    dataset: {
      total: pairs.length,
      dev: devPairs.length,
      held_out: heldOutPairs.length,
      unique_prompts_embedded: latenciesMs.length,
    },
    frozen_threshold: frozenThreshold,
    dev_sweep: devSweep,
    dev_at_frozen: devAtFrozen,
    held_out_at_frozen: heldOutAtFrozen,
    held_out_guard_outcomes: {
      total_negatives: heldOutNegatives.length,
      negatives_blocked_by_guard: negBlockedByGuard,
      negatives_passed_guard: negPassedGuard,
      total_positives: heldOutPositives.length,
      positives_blocked_by_guard: posBlockedByGuard,
    },
    latency_ms: {
      count: sortedLat.length,
      min: Number((sortedLat[0] ?? 0).toFixed(3)),
      mean: Number(meanLat.toFixed(3)),
      p50: Number(percentile(sortedLat, 50).toFixed(3)),
      p95: Number(percentile(sortedLat, 95).toFixed(3)),
      p99: Number(percentile(sortedLat, 99).toFixed(3)),
      max: Number((sortedLat[sortedLat.length - 1] ?? 0).toFixed(3)),
    },
  };

  console.log(JSON.stringify(summary, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
