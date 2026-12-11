import { z } from 'zod';
import { calculateTokenCostMicrodollars } from '@switchyard/shared';
import type { ProviderStreamEvent, ProviderUsage } from '@switchyard/shared';
import type { ModelPricingEntry } from '@switchyard/shared';
import type { OpenSyntheticResponse } from '../proxy/chat-transport.js';
import { readJsonBody, type ProviderBody } from '../proxy/response-transport.js';
import { assertSseContentType, SseParser } from '../proxy/sse-parser.js';

const usageSchema = z.object({
  prompt_tokens: z.number().int().nonnegative(),
  completion_tokens: z.number().int().nonnegative(),
  prompt_tokens_details: z
    .object({ cached_tokens: z.number().int().nonnegative().nullish() })
    .nullish(),
});
const message = z.object({ content: z.string().nullable(), refusal: z.string().nullish() });
const replySchema = z.object({
  choices: z.tuple([
    z.object({
      message,
      finish_reason: z.string().nullish(),
    }),
  ]),
  usage: usageSchema,
});
const eventSchema = z.object({
  choices: z
    .array(
      z.object({
        delta: z.object({ content: z.string().nullish(), refusal: z.string().nullish() }),
        finish_reason: z.string().nullish(),
      }),
    )
    .max(1),
  usage: usageSchema.nullish(),
});

function usageCounts(value: z.infer<typeof usageSchema>): ProviderUsage {
  return { inputTokens: value.prompt_tokens, outputTokens: value.completion_tokens };
}

export function normalizeChatCompletionResponse(
  source: ProviderBody,
  stream: boolean,
  signal: AbortSignal,
  pricing: ModelPricingEntry,
  start: number,
  cachedInputPrice = pricing.inputMicrodollarsPerMillion,
): Awaited<ReturnType<OpenSyntheticResponse>> {
  const encoder = new TextEncoder();
  const { contentType } = source;
  let usage: ProviderUsage | undefined;
  let cached = 0;
  let finishReason: string | undefined;
  const recordUsage = (value: z.infer<typeof usageSchema>) => {
    usage = usageCounts(value);
    cached = value.prompt_tokens_details?.cached_tokens ?? 0;
    if (cached > usage.inputTokens) throw new Error('Invalid provider usage');
    return usage;
  };

  async function* encodeJson() {
    const reply = replySchema.parse(await readJsonBody(source, signal));
    const counts = recordUsage(reply.usage);
    const { content, refusal } = reply.choices[0].message;
    finishReason = reply.choices[0].finish_reason ?? undefined;
    yield encoder.encode(
      JSON.stringify({
        kind: 'completed',
        text: content ?? refusal ?? '',
        ...(finishReason ? { finishReason } : {}),
        usage: counts,
      }),
    );
  }

  async function* encodeSse() {
    assertSseContentType(contentType);
    const batch: ProviderStreamEvent[] = [];
    const parser = new SseParser((frame) => {
      if (frame.kind === 'done') return;
      const event = eventSchema.parse(JSON.parse(frame.data));
      const choice = event.choices[0];
      const delta = choice?.delta;
      const text = delta?.content ?? delta?.refusal;
      if (text) batch.push({ kind: 'content', text });
      if (choice?.finish_reason) {
        finishReason = choice.finish_reason;
        batch.push({ kind: 'finish', finishReason: choice.finish_reason });
      }
      if (event.usage) {
        if (usage) throw new Error('Duplicate provider usage');
        batch.push({ kind: 'usage', usage: recordUsage(event.usage) });
      }
    });
    for await (const chunk of source.bytes) {
      for (let offset = 0; offset < chunk.length; offset += 4096) {
        parser.push(chunk.subarray(offset, offset + 4096));
        for (const event of batch) yield encoder.encode(`data: ${JSON.stringify(event)}\n\n`);
        batch.length = 0;
      }
    }
    if (parser.finish() !== 'done') throw new Error('Incomplete provider response');
    yield encoder.encode('data: [DONE]\n\n');
  }

  return {
    contentType: stream ? 'text/event-stream' : 'application/json',
    bytes: stream ? encodeSse() : encodeJson(),
    ...(source.failure ? { failure: source.failure } : {}),
    get attempt() {
      return {
        outcome: 'completed' as const,
        httpStatus: 200,
        tokensIn: usage?.inputTokens ?? null,
        tokensOut: usage?.outputTokens ?? null,
        actualCostMicrodollars: usage
          ? calculateTokenCostMicrodollars(
              BigInt(usage.inputTokens - cached),
              pricing.inputMicrodollarsPerMillion,
            ) +
            calculateTokenCostMicrodollars(BigInt(cached), cachedInputPrice) +
            calculateTokenCostMicrodollars(
              BigInt(usage.outputTokens),
              pricing.outputMicrodollarsPerMillion,
            )
          : null,
        durationMs: Math.round(performance.now() - start),
        errorCode: null,
        ...(finishReason ? { finishReason } : {}),
      };
    },
  };
}
