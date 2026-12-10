import { z } from 'zod';
import {
  GEMINI_FLASH_LITE_MODEL,
  calculateTokenCostMicrodollars,
  type ProviderStreamEvent,
  type ProviderUsage,
} from '@switchyard/shared';
import type { OpenSyntheticResponse } from '../proxy/chat-transport.js';
import { PolicyError } from '../policies/ip-throttle.js';
import type { ValidatedDispatchRequest } from '../policies/request-validation.js';
import { readJsonBody, type ProviderBody } from '../proxy/response-transport.js';
import { assertSseContentType, SseParser } from '../proxy/sse-parser.js';
import { createGeminiTransport, upstreamLimits } from './https-transport.js';

const PRICE_VALIDITY_MS = 30 * 86_400_000;

const geminiUsageSchema = z.object({
  promptTokenCount: z.number().int().nonnegative(),
  candidatesTokenCount: z.number().int().nonnegative().optional(),
  thoughtsTokenCount: z.number().int().nonnegative().optional(),
  cachedContentTokenCount: z.number().int().nonnegative().optional(),
});

const geminiPartSchema = z.object({
  text: z.string().optional(),
});

const geminiCandidateSchema = z.object({
  content: z
    .object({
      parts: z.array(geminiPartSchema).optional(),
    })
    .optional(),
});

const geminiResponseSchema = z.object({
  candidates: z.array(geminiCandidateSchema).optional(),
  usageMetadata: geminiUsageSchema.optional(),
});

export function validateGeminiChat(payload: ValidatedDispatchRequest, now = Date.now()): void {
  const age = now - Date.parse(GEMINI_FLASH_LITE_MODEL.lastVerified);
  if (age < 0 || age >= PRICE_VALIDITY_MS) {
    throw new PolicyError({
      code: 'UPSTREAM_UNAVAILABLE',
      message: 'Provider pricing needs verification',
      httpStatus: 503,
      retryable: true,
    });
  }
  if (
    payload.model !== GEMINI_FLASH_LITE_MODEL.modelId ||
    payload.messages.some(({ role }) => role === 'tool') ||
    (payload.temperature !== undefined && (payload.temperature < 0 || payload.temperature > 2)) ||
    (payload.max_tokens ?? 0) > GEMINI_FLASH_LITE_MODEL.maxOutputTokens
  ) {
    throw new PolicyError({
      code: 'INVALID_REQUEST',
      message: 'Unsupported model or parameter',
      httpStatus: 400,
      retryable: false,
    });
  }
}

function mapGeminiPayload(payload: ValidatedDispatchRequest, stream: boolean) {
  const systemParts: Array<{ text: string }> = [];
  const contents: Array<{ role: 'user' | 'model'; parts: Array<{ text: string }> }> = [];
  for (const msg of payload.messages) {
    if (msg.role === 'system') {
      systemParts.push({ text: msg.content });
    } else {
      contents.push({
        role: msg.role === 'assistant' ? 'model' : 'user',
        parts: [{ text: msg.content }],
      });
    }
  }
  return {
    model: GEMINI_FLASH_LITE_MODEL.modelId,
    stream,
    contents,
    ...(systemParts.length > 0 ? { systemInstruction: { parts: systemParts } } : {}),
    generationConfig: {
      maxOutputTokens: payload.max_tokens ?? 4096,
      ...(payload.temperature !== undefined ? { temperature: payload.temperature } : {}),
    },
  };
}

function normalizeGeminiResponse(
  source: ProviderBody,
  stream: boolean,
  signal: AbortSignal,
  start: number,
): Awaited<ReturnType<OpenSyntheticResponse>> {
  const encoder = new TextEncoder();
  const { contentType } = source;
  let usage: ProviderUsage | undefined;
  let cached = 0;

  const recordUsage = (value: z.infer<typeof geminiUsageSchema>): ProviderUsage => {
    const inputTokens = value.promptTokenCount;
    const outputTokens = (value.candidatesTokenCount ?? 0) + (value.thoughtsTokenCount ?? 0);
    cached = value.cachedContentTokenCount ?? 0;
    if (cached > inputTokens) throw new Error('Invalid provider usage');
    usage = { inputTokens, outputTokens };
    return usage;
  };

  const extractText = (parsed: z.infer<typeof geminiResponseSchema>): string =>
    (parsed.candidates?.[0]?.content?.parts ?? []).map((p) => p.text ?? '').join('');

  async function* encodeJson() {
    const reply = geminiResponseSchema.parse(await readJsonBody(source, signal));
    if (!reply.usageMetadata) throw new Error('Missing provider usage');
    const counts = recordUsage(reply.usageMetadata);
    yield encoder.encode(
      JSON.stringify({
        kind: 'completed',
        text: extractText(reply),
        usage: counts,
      }),
    );
  }

  async function* encodeSse() {
    assertSseContentType(contentType);
    const batch: ProviderStreamEvent[] = [];
    const parser = new SseParser((frame) => {
      if (frame.kind === 'done') return;
      const event = geminiResponseSchema.parse(JSON.parse(frame.data));
      const text = extractText(event);
      if (text) batch.push({ kind: 'content', text });
      if (event.usageMetadata) {
        recordUsage(event.usageMetadata);
      }
    });
    for await (const chunk of source.bytes) {
      for (let offset = 0; offset < chunk.length; offset += 4096) {
        parser.push(chunk.subarray(offset, offset + 4096));
        for (const event of batch) yield encoder.encode(`data: ${JSON.stringify(event)}\n\n`);
        batch.length = 0;
      }
    }
    parser.finish();
    if (usage) {
      yield encoder.encode(`data: ${JSON.stringify({ kind: 'usage', usage })}\n\n`);
    }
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
              GEMINI_FLASH_LITE_MODEL.inputMicrodollarsPerMillion,
            ) +
            calculateTokenCostMicrodollars(
              BigInt(cached),
              GEMINI_FLASH_LITE_MODEL.inputMicrodollarsPerMillion,
            ) +
            calculateTokenCostMicrodollars(
              BigInt(usage.outputTokens),
              GEMINI_FLASH_LITE_MODEL.outputMicrodollarsPerMillion,
            )
          : null,
        durationMs: Math.round(performance.now() - start),
        errorCode: null,
      };
    },
  };
}

export function geminiResponseSource(
  loadSecret: (orgId: string) => Promise<Buffer>,
  connect = createGeminiTransport(new Set([GEMINI_FLASH_LITE_MODEL.modelId])),
): OpenSyntheticResponse {
  return async ({ payload, orgId, signal: parent }, stream) => {
    if (!payload) throw new Error('Missing prepared payload');
    validateGeminiChat(payload);
    const signal = parent ?? AbortSignal.timeout(upstreamLimits.totalMs);
    const start = performance.now();
    const secret = await loadSecret(orgId);
    try {
      const result = await connect(
        mapGeminiPayload(payload, stream),
        secret.toString('utf8'),
        signal,
      );
      return normalizeGeminiResponse(result, stream, signal, start);
    } finally {
      secret.fill(0);
    }
  };
}
