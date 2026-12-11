import { randomBytes, randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type pg from 'pg';
import {
  GEMINI_FLASH_LITE_MODEL,
  GROQ_LLAMA_70B_MODEL,
  MOCK_DETERMINISTIC_MODEL,
  MOCK_FALLBACK_MODEL,
  OPENAI_CHAT_MODEL,
  type NormalizedProviderReply,
  type ProviderStreamEvent,
} from '@switchyard/shared';
import type { AppInstance } from '../app.js';
import type { BrowserPrincipal, VirtualKeyPolicy } from '../auth/authorization.js';
import { withTenant } from '../db/tenant.js';
import type { OpenSyntheticResponse } from '../proxy/chat-transport.js';
import {
  forwardProviderStream,
  readProviderJson,
  withAbort,
  writeWithBackpressure,
} from '../proxy/response-transport.js';
import { upstreamLimits, UpstreamTransportError } from '../providers/https-transport.js';
import { ProviderCredentialUnavailable } from '../providers/openai-credential.js';
import {
  AdmissionRejectedError,
  type AdmissionOrchestrator,
} from '../services/admission-orchestrator.js';
import { PolicyError } from '../policies/ip-throttle.js';

export const PLAYGROUND_ALLOWED_MODELS: readonly string[] = [
  MOCK_DETERMINISTIC_MODEL.modelId,
  MOCK_FALLBACK_MODEL.modelId,
  OPENAI_CHAT_MODEL.modelId,
  GEMINI_FLASH_LITE_MODEL.modelId,
  GROQ_LLAMA_70B_MODEL.modelId,
];

export const PLAYGROUND_KEY_POLICY: VirtualKeyPolicy = {
  allowedModels: PLAYGROUND_ALLOWED_MODELS,
  rpmLimit: 60,
  tpmLimit: 100_000,
  concurrentStreamLimit: 4,
  exactCacheEnabled: false,
  semanticCacheEnabled: false,
  piiRedactionEnabled: false,
  storePayloads: false,
};

export interface PlaygroundChatMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface PlaygroundChatRequest {
  model: string;
  messages: PlaygroundChatMessage[];
  stream?: boolean;
  max_tokens?: number;
  temperature?: number;
}

export interface PlaygroundChatHandlerInput {
  principal: BrowserPrincipal;
  request: PlaygroundChatRequest;
  signal: AbortSignal;
}

export type PlaygroundChatHandler = (
  input: PlaygroundChatHandlerInput,
  reply: FastifyReply,
) => Promise<void>;

export interface PlaygroundRoutesOptions {
  handler?: PlaygroundChatHandler;
  admission?: Pick<AdmissionOrchestrator, 'admitAndDispatch'>;
  open?: OpenSyntheticResponse;
  pool?: pg.Pool;
}

async function withPlaygroundAuthorization<T>(
  pool: pg.Pool | undefined,
  principal: BrowserPrincipal,
  fn: (virtualKeyId: string) => Promise<T>,
): Promise<T> {
  const virtualKeyId = randomUUID();
  if (!pool) {
    return fn(virtualKeyId);
  }

  // Non-gw_live_ prefix and unrecoverable random digest prevent data-plane bearer reuse.
  const keyPrefix = `pg_ephem_${randomBytes(6).toString('base64url')}`;
  const keyHash = randomBytes(32);
  const keyName = `playground:${principal.userId}`.slice(0, 255);

  await withTenant(pool, principal.orgId, async (client) => {
    await client.query(
      `INSERT INTO public.virtual_keys (
         id,
         org_id,
         name,
         key_prefix,
         key_hash,
         allowed_models,
         rpm_limit,
         tpm_limit,
         concurrent_stream_limit,
         exact_cache_enabled,
         semantic_cache_enabled,
         pii_redaction_enabled,
         store_payloads,
         revoked_at
       ) VALUES (
         $1, $2, $3, $4, $5,
         $6, $7, $8, $9,
         $10, $11, $12,
         $13, NULL
       )`,
      [
        virtualKeyId,
        principal.orgId,
        keyName,
        keyPrefix,
        keyHash,
        [...PLAYGROUND_KEY_POLICY.allowedModels],
        PLAYGROUND_KEY_POLICY.rpmLimit,
        PLAYGROUND_KEY_POLICY.tpmLimit,
        PLAYGROUND_KEY_POLICY.concurrentStreamLimit,
        PLAYGROUND_KEY_POLICY.exactCacheEnabled,
        PLAYGROUND_KEY_POLICY.semanticCacheEnabled,
        PLAYGROUND_KEY_POLICY.piiRedactionEnabled,
        PLAYGROUND_KEY_POLICY.storePayloads,
      ],
    );
  });

  try {
    return await fn(virtualKeyId);
  } finally {
    await withTenant(pool, principal.orgId, async (client) => {
      await client.query(
        `UPDATE public.virtual_keys
            SET revoked_at = COALESCE(revoked_at, clock_timestamp())
          WHERE id = $1 AND org_id = $2`,
        [virtualKeyId, principal.orgId],
      );
    }).catch(() => {});
  }
}

export function createPlaygroundChatHandler(
  admission: Pick<AdmissionOrchestrator, 'admitAndDispatch'>,
  open: OpenSyntheticResponse,
  pool?: pg.Pool,
): PlaygroundChatHandler {
  return async ({ principal, request, signal }, reply) => {
    if (!PLAYGROUND_ALLOWED_MODELS.includes(request.model)) {
      return reply.status(400).send({
        statusCode: 400,
        error: 'MODEL_NOT_SUPPORTED',
        message: 'Model is not authorized for playground.',
      });
    }

    const wantsStream = request.stream === true;
    const stopAt = new Date(Date.now() + upstreamLimits.totalMs);
    const id = `chatcmpl-${randomUUID()}`;
    const created = Math.floor(Date.now() / 1000);
    let model = request.model;
    let streamStarted = false;
    let sentError = false;
    let finalUsage: Extract<ProviderStreamEvent, { kind: 'usage' }> | undefined;
    let attemptUsage: { inputTokens: number; outputTokens: number } | undefined;
    let json: NormalizedProviderReply | undefined;
    let responseHeaders: Record<string, string> = {};

    const startStream = () => {
      if (streamStarted) return;
      streamStarted = true;
      reply.hijack();
      reply.raw.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-transform',
        connection: 'keep-alive',
        ...responseHeaders,
      });
    };

    const writeEvent = (event: ProviderStreamEvent, eventSignal: AbortSignal) => {
      startStream();
      if (event.kind === 'error') {
        sentError = true;
      }
      const chunk = { id, created, model, object: 'chat.completion.chunk' };
      const data =
        event.kind === 'error'
          ? { error: { code: event.code, message: 'Upstream inference failed.' } }
          : event.kind === 'usage'
            ? {
                ...chunk,
                choices: [],
                usage: {
                  prompt_tokens: event.usage.inputTokens,
                  completion_tokens: event.usage.outputTokens,
                  total_tokens: event.usage.inputTokens + event.usage.outputTokens,
                },
              }
            : event.kind === 'finish'
              ? {
                  ...chunk,
                  choices: [{ index: 0, delta: {}, finish_reason: event.finishReason }],
                }
              : {
                  ...chunk,
                  choices: [{ index: 0, delta: { content: event.text }, finish_reason: null }],
                };
      return writeWithBackpressure(reply.raw, `data: ${JSON.stringify(data)}\n\n`, eventSignal);
    };

    try {
      const result = await withPlaygroundAuthorization(pool, principal, (virtualKeyId) =>
        admission.admitAndDispatch(
          {
            principal: {
              type: 'virtual_key',
              keyId: virtualKeyId,
              orgId: principal.orgId,
              keyPolicy: PLAYGROUND_KEY_POLICY,
            },
            rawBody: request,
            rawBodyBytes: Buffer.byteLength(JSON.stringify(request)),
            leaseTtlMs: upstreamLimits.totalMs,
            deadlineAt: stopAt,
            hardDeadlineAt: stopAt,
            signal,
          },
          {
            async dispatch(dispatchRequest) {
              model = dispatchRequest.model;
              finalUsage = undefined;
              json = undefined;
              responseHeaders = {
                'x-request-id': dispatchRequest.requestId,
                ...(dispatchRequest.provider
                  ? { 'x-switchyard-provider': dispatchRequest.provider }
                  : {}),
              };
              const started = performance.now();
              const parent = dispatchRequest.signal ?? signal;
              let sawContent = false;
              try {
                parent.throwIfAborted();
                const body = await withAbort(
                  open({ ...dispatchRequest, signal: parent }, wantsStream),
                  parent,
                );
                const bodySignal = body.failure ? AbortSignal.any([parent, body.failure]) : parent;
                if (wantsStream) {
                  const succeeded = await forwardProviderStream(body, bodySignal, async (event) => {
                    if (event.kind === 'usage') {
                      finalUsage = event;
                      return;
                    }
                    if (event.kind === 'content') {
                      sawContent = true;
                      dispatchRequest.captureResponseText?.(event.text);
                    }
                    if (event.kind !== 'error' || sawContent) {
                      await writeEvent(event, bodySignal);
                    }
                  });
                  if (!succeeded && sawContent) {
                    return { ...body.attempt, outcome: 'mid_stream_error' };
                  }
                  if (succeeded !== (body.attempt.outcome === 'completed')) {
                    throw new Error('Mismatched provider completion');
                  }
                } else {
                  json = await readProviderJson(body, bodySignal);
                  if ((json.kind === 'completed') !== (body.attempt.outcome === 'completed')) {
                    throw new Error('Mismatched provider completion');
                  }
                  if (json.kind === 'completed') {
                    dispatchRequest.captureResponseText?.(json.text);
                  }
                }
                if (body.attempt.tokensIn !== undefined || body.attempt.tokensOut !== undefined) {
                  attemptUsage = {
                    inputTokens: body.attempt.tokensIn ?? 0,
                    outputTokens: body.attempt.tokensOut ?? 0,
                  };
                }
                return body.attempt;
              } catch (error) {
                const timedOut =
                  (error instanceof Error && error.name === 'TimeoutError') ||
                  (parent.reason instanceof Error && parent.reason.name === 'TimeoutError');
                const undispatched = error instanceof ProviderCredentialUnavailable;
                const providerStatus =
                  error instanceof UpstreamTransportError ? error.httpStatus : undefined;
                const cause: unknown = error instanceof Error ? error.cause : undefined;
                const code =
                  cause && typeof cause === 'object' && 'code' in cause ? cause.code : undefined;
                const retryableUpstream =
                  !signal.aborted &&
                  (timedOut ||
                    providerStatus === 429 ||
                    providerStatus === 500 ||
                    providerStatus === 502 ||
                    providerStatus === 503 ||
                    providerStatus === 504 ||
                    code === 'ECONNREFUSED' ||
                    code === 'ECONNRESET' ||
                    code === 'UND_ERR_SOCKET' ||
                    (error instanceof UpstreamTransportError && error.retryableNetworkError));
                const retryAfterMs =
                  error instanceof UpstreamTransportError ? error.retryAfterMs : undefined;
                return {
                  retryableUpstream,
                  ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
                  outcome: signal.aborted
                    ? 'client_aborted'
                    : parent.aborted && !timedOut
                      ? 'interrupted'
                      : sawContent
                        ? 'mid_stream_error'
                        : timedOut
                          ? 'pre_token_timeout'
                          : 'pre_token_error',
                  httpStatus: signal.aborted
                    ? 499
                    : timedOut
                      ? 504
                      : undispatched
                        ? 503
                        : providerStatus === 429
                          ? 429
                          : 502,
                  tokensIn: null,
                  tokensOut: null,
                  actualCostMicrodollars: undispatched ? 0n : null,
                  durationMs: Math.round(performance.now() - started),
                  errorCode: signal.aborted
                    ? 'CLIENT_ABORTED'
                    : timedOut
                      ? 'UPSTREAM_TIMEOUT'
                      : 'UPSTREAM_ERROR',
                };
              }
            },
          },
        ),
      );

      if (!streamStarted) {
        if (result.requestId) {
          reply.header('x-request-id', result.requestId);
        }
        if (result.logicalRequest?.finalProvider) {
          reply.header('x-switchyard-provider', result.logicalRequest.finalProvider);
        }
        reply.header(
          'x-switchyard-fallback',
          (result.logicalRequest?.attemptCount ?? 1) > 1 ? 'true' : 'false',
        );
      }

      if (signal.aborted || reply.raw.destroyed) {
        if (streamStarted && !reply.raw.writableEnded) {
          reply.raw.end();
        }
        return;
      }

      const succeeded = result.attemptResult?.outcome === 'completed';

      if (wantsStream) {
        if (streamStarted) {
          if (!succeeded && !sentError) {
            await writeEvent(
              {
                kind: 'error',
                code: 'UPSTREAM_ERROR',
              },
              signal,
            );
          }
          if (succeeded && finalUsage) {
            await writeEvent(finalUsage, signal);
          }
          await writeWithBackpressure(reply.raw, 'data: [DONE]\n\n', signal);
          reply.raw.end();
          return;
        }
        if (!succeeded) {
          const failureStatus = result.attemptResult?.httpStatus ?? 502;
          return reply.status(failureStatus).send({
            statusCode: failureStatus,
            error: result.attemptResult?.errorCode ?? 'UPSTREAM_ERROR',
            message: 'Playground inference failed.',
          });
        }
        if (finalUsage) {
          await writeEvent(finalUsage, signal);
        }
        startStream();
        await writeWithBackpressure(reply.raw, 'data: [DONE]\n\n', signal);
        reply.raw.end();
        return;
      }

      if (!succeeded || json?.kind !== 'completed') {
        const failureStatus = result.attemptResult?.httpStatus ?? 502;
        return reply.status(failureStatus).send({
          statusCode: failureStatus,
          error: result.attemptResult?.errorCode ?? 'UPSTREAM_ERROR',
          message: 'Playground inference failed.',
        });
      }

      const usage = finalUsage?.usage ?? attemptUsage;
      return reply.status(200).send({
        id,
        object: 'chat.completion',
        created,
        model,
        choices: [
          { index: 0, message: { role: 'assistant', content: json.text }, finish_reason: 'stop' },
        ],
        ...(usage
          ? {
              usage: {
                prompt_tokens: usage.inputTokens,
                completion_tokens: usage.outputTokens,
                total_tokens: usage.inputTokens + usage.outputTokens,
              },
            }
          : {}),
      });
    } catch (error) {
      if (signal.aborted || streamStarted) {
        if (streamStarted && !reply.raw.writableEnded) {
          reply.raw.end();
        }
        return;
      }
      if (error instanceof AdmissionRejectedError || error instanceof PolicyError) {
        return reply.status(error.httpStatus).send({
          statusCode: error.httpStatus,
          error: error.code,
          message: error.message,
        });
      }
      return reply.status(502).send({
        statusCode: 502,
        error: 'UPSTREAM_ERROR',
        message: 'Playground inference failed.',
      });
    }
  };
}

function validatePlaygroundBody(body: unknown): PlaygroundChatRequest | null {
  if (typeof body !== 'object' || body === null) {
    return null;
  }
  const obj = body as Record<string, unknown>;
  if (typeof obj.model !== 'string' || obj.model.trim() === '') {
    return null;
  }
  if (!Array.isArray(obj.messages) || obj.messages.length === 0) {
    return null;
  }
  for (const msg of obj.messages) {
    if (
      typeof msg !== 'object' ||
      msg === null ||
      typeof (msg as Record<string, unknown>).role !== 'string' ||
      typeof (msg as Record<string, unknown>).content !== 'string'
    ) {
      return null;
    }
  }
  return {
    model: obj.model.trim(),
    messages: obj.messages as PlaygroundChatMessage[],
    ...(typeof obj.stream === 'boolean' ? { stream: obj.stream } : {}),
    ...(typeof obj.max_tokens === 'number' ? { max_tokens: obj.max_tokens } : {}),
    ...(typeof obj.temperature === 'number' ? { temperature: obj.temperature } : {}),
  };
}

export async function registerPlaygroundRoutes(
  app: AppInstance,
  options: PlaygroundRoutesOptions = {},
  defaultPool?: pg.Pool,
): Promise<void> {
  const resolveHandler = (): PlaygroundChatHandler | undefined =>
    options.handler ??
    (options.admission && options.open
      ? createPlaygroundChatHandler(options.admission, options.open, options.pool ?? defaultPool)
      : undefined);

  // SW-4.5.1: Short-lived server-side playground operation (browser-session + CSRF protected)
  app.post(
    '/api/playground/chat/completions',
    {
      config: {
        authz: {
          principal: 'browser',
          minRole: 'member',
        },
      },
    },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const principal = req.principal as BrowserPrincipal;
      const parsed = validatePlaygroundBody(req.body);
      if (!parsed) {
        return reply.status(400).send({
          statusCode: 400,
          error: 'Bad Request',
          message: 'Invalid playground chat completion request.',
        });
      }

      const handler = resolveHandler();
      // A missing runtime inference adapter is an unavailable operation, not a completion.
      if (!handler) {
        return reply.status(503).send({
          statusCode: 503,
          error: 'Service Unavailable',
          message: 'Playground inference is unavailable.',
        });
      }

      const abortController = new AbortController();
      const onClose = () => {
        if (!reply.raw.writableFinished) abortController.abort();
      };
      reply.raw.once('close', onClose);
      if (reply.raw.destroyed) onClose();

      try {
        if (abortController.signal.aborted) return;
        await handler({ principal, request: parsed, signal: abortController.signal }, reply);
      } finally {
        reply.raw.off('close', onClose);
      }
    },
  );
}
