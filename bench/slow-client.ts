import fs from 'node:fs';
import path from 'node:path';
import { monitorEventLoopDelay, performance } from 'node:perf_hooks';
import { PassThrough } from 'node:stream';

async function main() {
  const histogram = monitorEventLoopDelay({ resolution: 10 });
  histogram.enable();

  const rssBeforeBytes = process.memoryUsage().rss;
  const start = performance.now();

  const stream = new PassThrough({ highWaterMark: 1024 });
  let backpressurePauses = 0;
  let chunksWritten = 0;
  let chunksConsumed = 0;
  let cancelled = false;

  const consumer = (async () => {
    for await (const _chunk of stream) {
      chunksConsumed += 1;
      await new Promise((r) => setTimeout(r, 2));
      if (chunksConsumed >= 25) {
        cancelled = true;
        stream.destroy();
        break;
      }
    }
  })();

  for (let i = 0; i < 100 && !cancelled; i++) {
    const ok = stream.write(Buffer.alloc(512, 'a'));
    chunksWritten += 1;
    if (!ok) {
      backpressurePauses += 1;
      await new Promise<void>((resolve) => {
        stream.once('drain', resolve);
        stream.once('close', resolve);
      });
    }
  }
  if (!stream.destroyed) {
    stream.end();
  }
  await consumer;

  histogram.disable();
  const rssAfterBytes = process.memoryUsage().rss;
  const durationMs = Number((performance.now() - start).toFixed(3));

  const result = {
    benchmark: 'SW-4.8.3-slow-client-memory',
    timestamp: new Date().toISOString(),
    durationMs,
    chunksWritten,
    chunksConsumed,
    backpressurePauses,
    cancelledOnDownstreamClose: cancelled,
    rssBeforeMb: Number((rssBeforeBytes / (1024 * 1024)).toFixed(2)),
    rssAfterMb: Number((rssAfterBytes / (1024 * 1024)).toFixed(2)),
    eventLoopDelayMs: {
      p50: Number((histogram.percentile(50) / 1e6).toFixed(3)),
      p95: Number((histogram.percentile(95) / 1e6).toFixed(3)),
      p99: Number((histogram.percentile(99) / 1e6).toFixed(3)),
    },
  };

  const outDir = path.join(process.cwd(), 'bench', 'results');
  fs.mkdirSync(outDir, { recursive: true });
  const outPath = path.join(outDir, 'slow-client.json');
  fs.writeFileSync(outPath, JSON.stringify(result, null, 2) + '\n');
  console.log(JSON.stringify(result, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
