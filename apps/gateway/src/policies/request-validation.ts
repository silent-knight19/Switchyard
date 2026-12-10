import { z } from 'zod';
import { PolicyError } from './ip-throttle.js';

export interface RequestValidationPolicy {
  readonly maxBodyBytes: number;
  readonly maxMessages: number;
  readonly requirePiiRedaction?: boolean;
}

export const DEFAULT_REQUEST_VALIDATION_POLICY: RequestValidationPolicy = {
  maxBodyBytes: 1_048_576, // 1 MiB
  maxMessages: 256,
  requirePiiRedaction: false,
};

export const ChatMessageSchema = z
  .object({
    role: z.enum(['system', 'user', 'assistant', 'tool']),
    content: z.string().min(1),
    name: z.string().min(1).max(64).optional(),
  })
  .strict();

export const DispatchRequestSchema = z
  .object({
    model: z.string().min(1).max(128),
    messages: z.array(ChatMessageSchema).min(1),
    max_tokens: z.number().int().positive().optional(),
    temperature: z.number().min(0).max(2).optional(),
    stream: z.boolean().optional(),
    pii_redaction: z.boolean().optional(),
  })
  .strict();

export type ValidatedDispatchRequest = z.infer<typeof DispatchRequestSchema>;

/**
 * Validates raw request size, strict schema (rejecting unknown fields),
 * message count limits, and PII-redaction guard (SW-2.5.4).
 */
export function validateDispatchRequest(
  rawBody: unknown,
  rawBodyBytes: number,
  policy: RequestValidationPolicy = DEFAULT_REQUEST_VALIDATION_POLICY,
): ValidatedDispatchRequest {
  if (!Number.isSafeInteger(rawBodyBytes) || rawBodyBytes < 0) {
    throw new PolicyError({
      code: 'INVALID_REQUEST',
      message: 'Invalid request body size',
      httpStatus: 400,
      retryable: false,
    });
  }

  if (rawBodyBytes > policy.maxBodyBytes) {
    throw new PolicyError({
      code: 'PAYLOAD_TOO_LARGE',
      message: `Request body (${rawBodyBytes} bytes) exceeds maximum allowed (${policy.maxBodyBytes} bytes)`,
      httpStatus: 413,
      retryable: false,
      details: { rawBodyBytes, maxBodyBytes: policy.maxBodyBytes },
    });
  }

  const parsed = DispatchRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new PolicyError({
      code: 'INVALID_REQUEST',
      message: 'Request body failed strict schema validation',
      httpStatus: 400,
      retryable: false,
      details: {
        issues: parsed.error.issues.map((issue) => ({
          path: issue.path.join('.'),
          code: issue.code,
        })),
      },
    });
  }

  const data = parsed.data;

  if (data.messages.length > policy.maxMessages) {
    throw new PolicyError({
      code: 'INVALID_REQUEST',
      message: `Message count (${data.messages.length}) exceeds maximum allowed (${policy.maxMessages})`,
      httpStatus: 400,
      retryable: false,
      details: { messageCount: data.messages.length, maxMessages: policy.maxMessages },
    });
  }

  if (data.pii_redaction === true || policy.requirePiiRedaction === true) {
    throw new PolicyError({
      code: 'PII_REDACTION_UNAVAILABLE',
      message:
        'Dispatch requiring PII redaction is rejected until Phase 3 PII redaction is implemented',
      httpStatus: 501,
      retryable: false,
    });
  }

  return data;
}
