import { z } from 'zod';
import { calculateTokenCostMicrodollars, MOCK_DETERMINISTIC_MODEL } from '@switchyard/shared';
import type { ProviderStreamEvent, ProviderUsage } from '@switchyard/shared';
import type { OpenSyntheticResponse } from '../proxy/chat-transport.js';
import { readJsonBody } from '../proxy/response-transport.js';
import { assertSseContentType, SseParser } from '../proxy/sse-parser.js';

const usageSchema = z.object({
  prompt_tokens: z.number().int().nonnegative(),
  completion_tokens: z.number().int().nonnegative(),
});
const message = z.object({ content: z.string() });
const replySchema = z.object({
  choices: z.tuple([z.object({ message })]),
  usage: usageSchema,
});
const eventSchema = z.object({
  choices: z.array(z.object({ delta: z.object({ content: z.string().optional() }) })).max(1),
  usage: usageSchema.nullish(),
});

function usageCounts(value: z.infer<typeof usageSchema>): ProviderUsage {
  return { inputTokens: value.prompt_tokens, outputTokens: value.completion_tokens };
}

/** Private mock only. The operator selects a port. Host, path and headers are fixed. */
export function loopbackMockResponseSource(port: number): OpenSyntheticResponse {
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new RangeError('Invalid mock upstream port');
  }
  const endpoint = `http://127.0.0.1:${port}/v1/chat/completions`;
  return async (dispatch, stream) => {
    if (!dispatch.payload || dispatch.model !== MOCK_DETERMINISTIC_MODEL.modelId) {
      throw new Error('Invalid mock dispatch');
    }
    const start = performance.now();
    const signal = dispatch.signal ?? AbortSignal.timeout(15_000);
    const response = await fetch(endpoint, {
      method: 'POST',
      signal,
      redirect: 'error',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        model: 'mock-chat-v1',
        messages: dispatch.payload.messages,
        stream,
        ...(stream ? { stream_options: { include_usage: true } } : {}),
      }),
    });
    if (response.status !== 200 || !response.body) {
      await response.body?.cancel();
      throw new Error('Mock upstream rejected dispatch');
    }

    const encoder = new TextEncoder();
    const contentType = response.headers.get('content-type') ?? '';
    const source = { contentType, bytes: response.body };
    let usage: ProviderUsage | undefined;

    async function* encodeJson() {
      const reply = replySchema.parse(await readJsonBody(source, signal));
      usage = usageCounts(reply.usage);
      yield encoder.encode(
        JSON.stringify({
          kind: 'completed',
          text: reply.choices[0].message.content,
          usage,
        }),
      );
    }

    async function* encodeSse() {
      assertSseContentType(contentType);
      const batch: ProviderStreamEvent[] = [];
      const parser = new SseParser((frame) => {
        if (frame.kind === 'done') return;
        const event = eventSchema.parse(JSON.parse(frame.data));
        const text = event.choices[0]?.delta.content;
        if (text) batch.push({ kind: 'content', text });
        if (event.usage) {
          if (usage) throw new Error('Duplicate mock usage');
          usage = usageCounts(event.usage);
          batch.push({ kind: 'usage', usage });
        }
      });
      for await (const chunk of source.bytes) {
        for (let offset = 0; offset < chunk.length; offset += 4096) {
          parser.push(chunk.subarray(offset, offset + 4096));
          for (const event of batch) yield encoder.encode(`data: ${JSON.stringify(event)}\n\n`);
          batch.length = 0;
        }
      }
      if (parser.finish() !== 'done') throw new Error('Incomplete mock response');
      yield encoder.encode('data: [DONE]\n\n');
    }

    return {
      contentType: stream ? 'text/event-stream' : 'application/json',
      bytes: stream ? encodeSse() : encodeJson(),
      get attempt() {
        return {
          outcome: 'completed' as const,
          httpStatus: 200,
          tokensIn: usage?.inputTokens ?? null,
          tokensOut: usage?.outputTokens ?? null,
          actualCostMicrodollars: usage
            ? calculateTokenCostMicrodollars(
                BigInt(usage.inputTokens),
                MOCK_DETERMINISTIC_MODEL.inputMicrodollarsPerMillion,
              ) +
              calculateTokenCostMicrodollars(
                BigInt(usage.outputTokens),
                MOCK_DETERMINISTIC_MODEL.outputMicrodollarsPerMillion,
              )
            : null,
          durationMs: Math.round(performance.now() - start),
          errorCode: null,
        };
      },
    };
  };
}
