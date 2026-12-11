import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import type { OpenSyntheticResponse } from '../apps/gateway/src/proxy/chat-transport.js';
import { MOCK_DETERMINISTIC_MODEL, startBenchGateway } from './harness.js';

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

async function measureSse(
  url: string,
  headers: Record<string, string>,
  body: string,
): Promise<Sample> {
  const start = performance.now();
  let ttftMs = 0;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body,
  });
  if (!res.ok || !res.body) {
    throw new Error(`Unexpected response ${res.status}`);
  }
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
      res.write(
        `data: ${JSON.stringify({ id: 'chatcmpl-bench', object: 'chat.completion.chunk', choices: [{ index: 0, delta: { content: `chunk-${i} ` } }] })}\n\n`,
      );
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

  const upstreamSource: OpenSyntheticResponse = async (input) => {
    const res = await fetch(upstreamUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: input.model, stream: true, messages: input.payload.messages }),
      signal: input.signal,
    });
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    async function* bytes() {
      const reader = res.body!.getReader();
      let buf = '';
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split('\n');
        buf = lines.pop() ?? '';
        for (const raw of lines) {
          const line = raw.trim();
          if (!line.startsWith('data:')) continue;
          const data = line.slice(5).trim();
          if (data === '[DONE]') {
            yield encoder.encode('data: [DONE]\n\n');
            return;
          }
          try {
            const parsed = JSON.parse(data) as {
              choices?: Array<{ delta?: { content?: string } }>;
            };
            const text = parsed.choices?.[0]?.delta?.content;
            if (text) {
              yield encoder.encode(`data: ${JSON.stringify({ kind: 'content', text })}\n\n`);
            }
          } catch {
            // ignore non-JSON
          }
        }
      }
      yield encoder.encode('data: [DONE]\n\n');
    }
    return {
      contentType: 'text/event-stream',
      bytes: bytes(),
      attempt: {
        outcome: 'completed',
        httpStatus: res.status,
        tokensIn: 10,
        tokensOut: 5,
        durationMs: 1,
        actualCostMicrodollars: 2n,
        errorCode: null,
      },
    };
  };

  const gw = await startBenchGateway({ responseSource: upstreamSource });
  const gatewayUrl = `${gw.baseUrl}/v1/chat/completions`;
  const payload = JSON.stringify({
    model: MOCK_DETERMINISTIC_MODEL.modelId,
    stream: true,
    messages: [{ role: 'user', content: 'benchmark' }],
  });

  const iterations = 50;
  const directSamples: Sample[] = [];
  const gatewaySamples: Sample[] = [];

  try {
    for (let i = 0; i < iterations; i++) {
      directSamples.push(await measureSse(upstreamUrl, {}, payload));
      gatewaySamples.push(
        await measureSse(gatewayUrl, { authorization: `Bearer ${gw.apiKey}` }, payload),
      );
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
    fs.writeFileSync(
      path.join(outDir, 'streaming-overhead.json'),
      JSON.stringify(result, null, 2) + '\n',
    );
    console.log(JSON.stringify(result, null, 2));
  } finally {
    await gw.cleanup();
    upstream.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
