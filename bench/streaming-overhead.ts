import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

interface Sample {
  ttftMs: number;
  totalMs: number;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return Number(sorted[idx]!.toFixed(3));
}

function summarize(samples: Sample[]) {
  const ttfts = samples.map((s) => s.ttftMs).sort((a, b) => a - b);
  const totals = samples.map((s) => s.totalMs).sort((a, b) => a - b);
  return {
    count: samples.length,
    ttftMs: {
      p50: percentile(ttfts, 50),
      p95: percentile(ttfts, 95),
      p99: percentile(ttfts, 99),
    },
    totalMs: {
      p50: percentile(totals, 50),
      p95: percentile(totals, 95),
      p99: percentile(totals, 99),
    },
  };
}

async function measureSse(url: string): Promise<Sample> {
  const start = performance.now();
  let ttftMs = 0;
  const res = await fetch(url);
  if (!res.body) throw new Error('Missing response body');
  const reader = res.body.getReader();
  let first = true;
  while (true) {
    const { done } = await reader.read();
    if (first) {
      ttftMs = performance.now() - start;
      first = false;
    }
    if (done) break;
  }
  return { ttftMs, totalMs: performance.now() - start };
}

async function main() {
  const upstream = http.createServer((_req, res) => {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    let i = 0;
    const timer = setInterval(() => {
      i += 1;
      res.write(`data: {"chunk":${i}}\n\n`);
      if (i >= 5) {
        clearInterval(timer);
        res.write('data: [DONE]\n\n');
        res.end();
      }
    }, 2);
  });

  await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const upstreamPort = (upstream.address() as { port: number }).port;
  const upstreamUrl = `http://127.0.0.1:${upstreamPort}/v1/chat/completions`;

  const gateway = http.createServer(async (_req, res) => {
    const upRes = await fetch(upstreamUrl);
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    if (!upRes.body) {
      res.end();
      return;
    }
    const reader = upRes.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      res.write(value);
    }
    res.end();
  });

  await new Promise<void>((resolve) => gateway.listen(0, '127.0.0.1', resolve));
  const gatewayPort = (gateway.address() as { port: number }).port;
  const gatewayUrl = `http://127.0.0.1:${gatewayPort}/v1/chat/completions`;

  const iterations = 50;
  const directSamples: Sample[] = [];
  const gatewaySamples: Sample[] = [];

  for (let i = 0; i < iterations; i++) {
    directSamples.push(await measureSse(upstreamUrl));
    gatewaySamples.push(await measureSse(gatewayUrl));
  }

  const direct = summarize(directSamples);
  const switchyard = summarize(gatewaySamples);
  const overheadMs = {
    ttftP50: Number((switchyard.ttftMs.p50 - direct.ttftMs.p50).toFixed(3)),
    ttftP95: Number((switchyard.ttftMs.p95 - direct.ttftMs.p95).toFixed(3)),
    totalP50: Number((switchyard.totalMs.p50 - direct.totalMs.p50).toFixed(3)),
    totalP95: Number((switchyard.totalMs.p95 - direct.totalMs.p95).toFixed(3)),
  };

  const result = {
    benchmark: 'SW-4.8.1-streaming-overhead',
    timestamp: new Date().toISOString(),
    iterations,
    direct,
    switchyard,
    overheadMs,
  };

  const outDir = path.join(process.cwd(), 'bench', 'results');
  fs.mkdirSync(outDir, { recursive: true });
  const outPath = path.join(outDir, 'streaming-overhead.json');
  fs.writeFileSync(outPath, JSON.stringify(result, null, 2) + '\n');

  gateway.close();
  upstream.close();
  console.log(JSON.stringify(result, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
