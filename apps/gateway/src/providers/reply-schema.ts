import {
  PROVIDER_REPLY_ERROR_CODES,
  type NormalizedProviderReply,
  type ProviderStreamEvent,
  type ProviderUsage,
} from '@switchyard/shared';
import { z } from 'zod';

const tokenCount = z.number().int().nonnegative();
const usage = z.strictObject({
  inputTokens: tokenCount,
  outputTokens: tokenCount,
}) satisfies z.ZodType<ProviderUsage>;

const error = z.strictObject({
  kind: z.literal('error'),
  code: z.enum(PROVIDER_REPLY_ERROR_CODES),
});

export const providerStreamEventSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('content'), text: z.string().min(1) }),
  z.strictObject({ kind: z.literal('usage'), usage }),
  z.strictObject({ kind: z.literal('finish'), finishReason: z.string().min(1) }),
  error,
]) satisfies z.ZodType<ProviderStreamEvent>;

export const normalizedProviderReplySchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('completed'),
    text: z.string(),
    finishReason: z.string().min(1).optional(),
    usage: usage.optional(),
  }),
  error,
]);

export class ProviderReplyValidationError extends Error {
  readonly code = 'MALFORMED_PROVIDER_REPLY';

  constructor() {
    super('Malformed normalized provider reply');
    this.name = 'ProviderReplyValidationError';
  }
}

/** Validates a provider adapter's normalized event, without exposing its input on failure. */
export function parseProviderStreamEvent(value: unknown): ProviderStreamEvent {
  const result = providerStreamEventSchema.safeParse(value);
  if (!result.success) throw new ProviderReplyValidationError();
  return result.data;
}

export function parseNormalizedProviderReply(value: unknown): NormalizedProviderReply {
  const result = normalizedProviderReplySchema.safeParse(value);
  if (!result.success) throw new ProviderReplyValidationError();
  const reply = result.data;
  if (reply.kind === 'error') return reply;
  return {
    kind: 'completed',
    text: reply.text,
    ...(reply.finishReason === undefined ? {} : { finishReason: reply.finishReason }),
    ...(reply.usage === undefined ? {} : { usage: reply.usage }),
  };
}
