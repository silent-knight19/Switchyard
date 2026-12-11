import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { monitorEventLoopDelay, performance } from 'node:perf_hooks';
import type { OpenSyntheticResponse } from '../apps/gateway/src/proxy/chat-transport.js';
import { MOCK_DETERMINISTIC_MODEL, startBenchGateway } from './harness.js';

async function main() {
  let upstreamAborted = false;
  const upstream = http.createServer((req, res) => {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    let i = 0;
    const timer = setInterval(() => {
      if (res.destroyed || req.destroyed) {
        clearInterval(timer);
        upstreamAborted = true;
        return;
      }
      i += 1;
      res.write(
        `data: ${JSON.stringify({ id: 'chatcmpl-slow', object: 'chat.completion.chunk', choices: [{ index: 0, delta: { content: 'a'.repeat(256) } }] })}\n\n`,
      );
      if (i >= 100) {
        clearInterval(timer);
        res.write('data: [DONE]\n\n');
        res.end();
      }
    }, 1);
    req.on('close', () => {
      clearInterval(timer);
      upstreamAborted = true;
    });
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
  const histogram = monitorEventLoopDelay({ resolution: 10 });
  histogram.enable();

  const rssBeforeBytes = process.memoryUsage().rss;
  const start = performance.now();
  let chunksConsumed = 0;
  let cancelled = false;

  try {
    const controller = new AbortController();
    const res = await fetch(`${gw.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${gw.apiKey}`,
      },
      body: JSON.stringify({
        model: MOCK_DETERMINISTIC_MODEL.modelId,
        stream: true,
        messages: [{ role: 'user', content: 'slow-client' }],
      }),
      signal: controller.signal,
    });

    if (!res.ok || !res.body) {
      throw new Error(`Unexpected response ${res.status}`);
    }

    const reader = res.body.getReader();
    try {
      while (true) {
        const { done } = await reader.read();
        if (done) break;
        chunksConsumed += 1;
        await new Promise((r) => setTimeout(r, 2));
        if (chunksConsumed >= 25) {
          cancelled = true;
          controller.abort();
          break;
        }
      }
    } catch {
      // Expected AbortError after controller.abort()
    }

    await new Promise((r) => setTimeout(r, 20));
    histogram.disable();
    const rssAfterBytes = process.memoryUsage().rss;
    const durationMs = Number((performance.now() - start).toFixed(3));

    const result = {
      benchmark: 'SW-4.8.3-slow-client-memory',
      timestamp: new Date().toISOString(),
      durationMs,
      chunksConsumed,
      cancelledOnDownstreamClose: cancelled,
      upstreamAborted,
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
    fs.writeFileSync(path.join(outDir, 'slow-client.json'), JSON.stringify(result, null, 2) + '\n');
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
