import { randomUUID } from 'node:crypto';
import type { FastifyInstance, FastifyReply } from 'fastify';
import { z } from 'zod';
import type { NormalizedProviderReply, ProviderStreamEvent } from '@switchyard/shared';
import type { GatewayConfig } from '../config/index.js';
import type {
  NormalizedAttemptResult,
  ProviderDispatchRequest,
  SyntheticDispatcher,
} from '../providers/contracts.js';
import { ProviderCredentialUnavailable } from '../providers/openai-credential.js';
import { upstreamLimits, UpstreamTransportError } from '../providers/https-transport.js';
import { normalizeSyntheticReply } from '../providers/synthetic-mock.js';
import {
  AdmissionRejectedError,
  type AdmissionOrchestrator,
} from '../services/admission-orchestrator.js';
import { PolicyError } from '../policies/ip-throttle.js';
import {
  buildCanonicalJsonResponse,
  buildCanonicalSseChunks,
} from '../cache/exact-cache-service.js';
import { MAX_CANONICAL_RESPONSE_BYTES } from '../cache/exact-cache-repo.js';
import {
  forwardProviderStream,
  readProviderJson,
  withAbort,
  writeWithBackpressure,
  type ProviderBody,
} from './response-transport.js';

const REQUEST_DEADLINE_MS = upstreamLimits.totalMs;
const REQUEST_BODY_LIMIT = 512 * 1024;
const errorEvent = { kind: 'error', code: 'UPSTREAM_ERROR' } as const;

const keyPolicy = z.object({
  allowedModels: z.array(z.string()),
  rpmLimit: z.number().int().positive(),
  tpmLimit: z.number().int().positive(),
  concurrentStreamLimit: z.number().int().positive(),
  exactCacheEnabled: z.boolean(),
  semanticCacheEnabled: z.boolean(),
  piiRedactionEnabled: z.boolean(),
  storePayloads: z.boolean(),
});

function usageFields(usage: { inputTokens: number; outputTokens: number }) {
  return {
    prompt_tokens: usage.inputTokens,
    completion_tokens: usage.outputTokens,
    total_tokens: usage.inputTokens + usage.outputTokens,
  };
}

interface SyntheticResponse extends ProviderBody {
  readonly attempt: NormalizedAttemptResult;
}

export type OpenSyntheticResponse = (
  request: ProviderDispatchRequest,
  stream: boolean,
) => Promise<SyntheticResponse>;

export function privateChatEnabled(config: GatewayConfig): boolean {
  return (
    config.NODE_ENV !== 'production' &&
    config.MOCK_PROVIDER_ENABLED &&
    (config.HOST === '127.0.0.1' || config.HOST === '::1')
  );
}

export function mockResponseSource(dispatcher: SyntheticDispatcher): OpenSyntheticResponse {
  return async (request, stream) => {
    const attempt = await dispatcher.dispatch(request);
    const result = normalizeSyntheticReply(attempt);
    const encoder = new TextEncoder();
    async function* bytes() {
      if (!stream) {
        yield encoder.encode(JSON.stringify(result));
        return;
      }
      if (result.kind === 'error') {
        yield encoder.encode(`data: ${JSON.stringify(result)}\n\n`);
      } else {
        const content: ProviderStreamEvent = { kind: 'content', text: result.text };
        yield encoder.encode(`data: ${JSON.stringify(content)}\n\n`);
        if (result.usage) {
          yield encoder.encode(
            `data: ${JSON.stringify({ kind: 'usage', usage: result.usage })}\n\n`,
          );
        }
      }
      yield encoder.encode('data: [DONE]\n\n');
    }
    return {
      contentType: stream ? 'text/event-stream' : 'application/json',
      bytes: bytes(),
      attempt,
    };
  };
}

export function registerPrivateChatRoute(
  app: FastifyInstance,
  admission: Pick<AdmissionOrchestrator, 'admitAndDispatch'>,
  open: OpenSyntheticResponse,
  trustedOrigin: string,
): void {
  const shutdown = new AbortController();
  app.addHook('preClose', async () =>
    shutdown.abort(new DOMException('Gateway shutting down', 'GatewayShutdown')),
  );
  app.post<{ Body: unknown }>(
    '/v1/chat/completions',
    {
      bodyLimit: REQUEST_BODY_LIMIT,
      errorHandler(error, request, reply) {
        const failureStatus = error.statusCode ?? 500;
        const code =
          failureStatus === 413
            ? 'PAYLOAD_TOO_LARGE'
            : failureStatus < 500
              ? 'INVALID_REQUEST'
              : 'REQUEST_INTERRUPTED';
        request.log.warn({ code }, 'Chat request rejected');
        return reply
          .header('cache-control', 'no-store')
          .code(failureStatus)
          .send({ error: { code } });
      },
      config: { authz: { principal: 'virtual_key' } },
    },
    async (request, reply) => {
      reply.header('cache-control', 'no-store');
      const principal = request.principal;
      const policy = keyPolicy.safeParse(
        principal?.type === 'virtual_key' ? principal.keyPolicy : undefined,
      );
      if (!policy.success || principal?.type !== 'virtual_key') {
        return reply.code(401).send({ error: { code: 'AUTHENTICATION_REQUIRED' } });
      }
      if (shutdown.signal.aborted) return reply.code(503).send({ error: { code: 'INTERRUPTED' } });

      const wantsStream = (request.body as { stream?: unknown } | null)?.stream === true;
      const client = new AbortController();
      const deadline = AbortSignal.timeout(REQUEST_DEADLINE_MS);
      const requestSignal = AbortSignal.any([client.signal, shutdown.signal, deadline]);
      const onClose = () => {
        if (!reply.raw.writableFinished) client.abort();
      };
      reply.raw.once('close', onClose);
      if (reply.raw.destroyed) client.abort();

      const id = `chatcmpl-${randomUUID()}`;
      const created = Math.floor(Date.now() / 1000);
      // Cache serving must be integrated inside admission, never before its safety gates.
      let model = '';
      let hijacked = false;
      let sentError = false;
      let json: NormalizedProviderReply | undefined;
      let finalUsage: Extract<ProviderStreamEvent, { kind: 'usage' }> | undefined;
      let finalFinishReason: string | undefined;
      const startStream = () => {
        if (hijacked) return;
        setupSse(reply, request.headers.origin === trustedOrigin ? trustedOrigin : undefined);
        hijacked = true;
      };
      const writeEvent = (event: ProviderStreamEvent, signal: AbortSignal) => {
        startStream();
        if (event.kind === 'error') sentError = true;
        const chunk = { id, created, model, object: 'chat.completion.chunk' };
        const data =
          event.kind === 'error'
            ? { error: { code: event.code } }
            : event.kind === 'usage'
              ? { ...chunk, choices: [], usage: usageFields(event.usage) }
              : event.kind === 'finish'
                ? {
                    ...chunk,
                    choices: [{ index: 0, delta: {}, finish_reason: event.finishReason }],
                  }
                : {
                    ...chunk,
                    choices: [{ index: 0, delta: { content: event.text }, finish_reason: null }],
                  };
        return writeWithBackpressure(reply.raw, `data: ${JSON.stringify(data)}\n\n`, signal);
      };

      try {
        const stopAt = new Date(Date.now() + REQUEST_DEADLINE_MS);
        const outcome = await admission.admitAndDispatch(
          {
            principal: { ...principal, keyPolicy: policy.data },
            rawBody: request.body,
            rawBodyBytes: Buffer.byteLength(JSON.stringify(request.body) ?? ''),
            ...(request.headers['cache-control'] !== undefined
              ? { cacheControlHeader: request.headers['cache-control'] }
              : {}),
            leaseTtlMs: REQUEST_DEADLINE_MS,
            deadlineAt: stopAt,
            hardDeadlineAt: stopAt,
            signal: requestSignal,
          },
          {
            async dispatch(dispatchRequest) {
              model = dispatchRequest.model;
              finalUsage = undefined;
              finalFinishReason = undefined;
              json = undefined;
              const streamMeta: {
                usage?: Extract<ProviderStreamEvent, { kind: 'usage' }>;
                finishReason?: string;
              } = {};
              const upstream = new AbortController();
              const started = performance.now();
              let sawContent = false;
              const streamedParts: string[] = [];
              let streamedBytes = 0;
              const parent = dispatchRequest.signal ?? requestSignal;
              const operationSignal = AbortSignal.any([parent, upstream.signal]);
              const firstContent = new AbortController();
              const firstContentTimer = setTimeout(() => {
                firstContent.abort(
                  new DOMException('Upstream first token deadline', 'TimeoutError'),
                );
              }, upstreamLimits.firstTokenMs);
              const responseSignal = AbortSignal.any([operationSignal, firstContent.signal]);
              try {
                responseSignal.throwIfAborted();
                const body = await withAbort(
                  open({ ...dispatchRequest, signal: responseSignal }, wantsStream),
                  responseSignal,
                );
                const bodySignal = body.failure
                  ? AbortSignal.any([responseSignal, body.failure])
                  : responseSignal;
                if (wantsStream) {
                  const succeeded = await forwardProviderStream(body, bodySignal, async (event) => {
                    if (event.kind === 'usage') {
                      finalUsage = event;
                      streamMeta.usage = event;
                      return;
                    }
                    if (event.kind === 'finish') {
                      finalFinishReason = event.finishReason;
                      streamMeta.finishReason = event.finishReason;
                      return;
                    }
                    if (event.kind === 'content') {
                      clearTimeout(firstContentTimer);
                      sawContent = true;
                      dispatchRequest.captureResponseText?.(event.text);
                      if (streamedBytes <= MAX_CANONICAL_RESPONSE_BYTES) {
                        streamedBytes += Buffer.byteLength(event.text, 'utf8');
                        if (streamedBytes <= MAX_CANONICAL_RESPONSE_BYTES) {
                          streamedParts.push(event.text);
                        }
                      }
                    }
                    if (event.kind !== 'error' || sawContent) await writeEvent(event, bodySignal);
                  });
                  if (!succeeded && sawContent) {
                    return { ...body.attempt, outcome: 'mid_stream_error' };
                  }
                  if (succeeded !== (body.attempt.outcome === 'completed'))
                    throw new Error('Mismatched provider completion');
                  if (
                    succeeded &&
                    body.attempt.outcome === 'completed' &&
                    streamedBytes <= MAX_CANONICAL_RESPONSE_BYTES
                  ) {
                    const finishReason =
                      streamMeta.finishReason ?? body.attempt.finishReason ?? 'stop';
                    dispatchRequest.captureCacheCompletion?.({
                      model: dispatchRequest.model,
                      text: streamedParts.join(''),
                      finishReason,
                      ...(streamMeta.usage ? { usage: streamMeta.usage.usage } : {}),
                    });
                  }
                } else {
                  json = await readProviderJson(body, bodySignal);
                  if ((json.kind === 'completed') !== (body.attempt.outcome === 'completed')) {
                    throw new Error('Mismatched provider completion');
                  }
                }
                if (json?.kind === 'completed') {
                  dispatchRequest.captureResponseText?.(json.text);
                  if (body.attempt.outcome === 'completed') {
                    const finishReason = json.finishReason ?? body.attempt.finishReason ?? 'stop';
                    dispatchRequest.captureCacheCompletion?.({
                      model: dispatchRequest.model,
                      text: json.text,
                      finishReason,
                      ...(json.usage ? { usage: json.usage } : {}),
                    });
                  }
                }
                return body.attempt;
              } catch (error) {
                upstream.abort();
                const timedOut =
                  deadline.aborted ||
                  (error instanceof Error && error.name === 'TimeoutError') ||
                  (parent.reason instanceof Error && parent.reason.name === 'TimeoutError');
                if (!client.signal.aborted && !shutdown.signal.aborted) {
                  request.log.warn(
                    {
                      code: timedOut ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_ERROR',
                    },
                    'Chat upstream attempt failed',
                  );
                }
                const undispatched = error instanceof ProviderCredentialUnavailable;
                const providerStatus =
                  error instanceof UpstreamTransportError ? error.httpStatus : undefined;
                const cause: unknown = error instanceof Error ? error.cause : undefined;
                const code =
                  cause && typeof cause === 'object' && 'code' in cause ? cause.code : undefined;
                const retryableUpstream =
                  !client.signal.aborted &&
                  !shutdown.signal.aborted &&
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
                  outcome: client.signal.aborted
                    ? 'client_aborted'
                    : shutdown.signal.aborted || (parent.aborted && !timedOut)
                      ? 'interrupted'
                      : sawContent
                        ? 'mid_stream_error'
                        : timedOut
                          ? 'pre_token_timeout'
                          : 'pre_token_error',
                  httpStatus: client.signal.aborted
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
                  errorCode: client.signal.aborted
                    ? 'CLIENT_ABORTED'
                    : timedOut
                      ? 'UPSTREAM_TIMEOUT'
                      : 'UPSTREAM_ERROR',
                };
              } finally {
                clearTimeout(firstContentTimer);
              }
            },
          },
        );

        if (client.signal.aborted || reply.raw.destroyed) return;
        if (outcome.cachedCompletion !== undefined) {
          if (wantsStream) {
            startStream();
            for (const chunk of buildCanonicalSseChunks(id, created, outcome.cachedCompletion)) {
              await writeWithBackpressure(reply.raw, chunk, requestSignal);
            }
            reply.raw.end();
            return;
          }
          return reply
            .code(200)
            .send(buildCanonicalJsonResponse(id, created, outcome.cachedCompletion));
        }
        if (wantsStream && outcome.attemptResult.outcome === 'completed') startStream();
        if (hijacked) {
          if (outcome.attemptResult.outcome !== 'completed' && !sentError) {
            await writeEvent(errorEvent, requestSignal);
          }
          if (outcome.attemptResult.outcome === 'completed') {
            const finish = {
              id,
              created,
              model,
              object: 'chat.completion.chunk',
              choices: [{ index: 0, delta: {}, finish_reason: finalFinishReason ?? 'stop' }],
            };
            await writeWithBackpressure(
              reply.raw,
              `data: ${JSON.stringify(finish)}\n\n`,
              requestSignal,
            );
            if (finalUsage) await writeEvent(finalUsage, requestSignal);
          }
          await writeWithBackpressure(reply.raw, 'data: [DONE]\n\n', requestSignal);
          reply.raw.end();
          return;
        }
        if (outcome.attemptResult.outcome !== 'completed') {
          return reply
            .code(outcome.attemptResult.httpStatus ?? 502)
            .send({ error: { code: 'UPSTREAM_ERROR' } });
        }
        if (wantsStream) throw new Error('Missing provider response');
        if (json?.kind !== 'completed') throw new Error('Missing normalized reply');
        return reply.code(200).send({
          id,
          created,
          model,
          object: 'chat.completion',
          choices: [
            {
              index: 0,
              message: { role: 'assistant', content: json.text },
              finish_reason: json.finishReason ?? 'stop',
            },
          ],
          ...(json.usage ? { usage: usageFields(json.usage) } : {}),
        });
      } catch (error) {
        if (client.signal.aborted || reply.raw.destroyed) return;
        if (hijacked) {
          if (requestSignal.aborted) {
            reply.raw.destroy();
            return;
          }
          try {
            if (!sentError) await writeEvent(errorEvent, requestSignal);
            await writeWithBackpressure(reply.raw, 'data: [DONE]\n\n', requestSignal);
            reply.raw.end();
          } catch {
            reply.raw.destroy();
          }
          return;
        }
        if (error instanceof AdmissionRejectedError || error instanceof PolicyError) {
          return reply.code(error.httpStatus).send({ error: { code: error.code } });
        }
        return reply
          .code(deadline.aborted ? 504 : 503)
          .send({ error: { code: 'REQUEST_INTERRUPTED' } });
      } finally {
        reply.raw.off('close', onClose);
      }
    },
  );
}

function setupSse(reply: FastifyReply, corsOrigin: string | undefined): void {
  reply.header('content-type', 'text/event-stream; charset=utf-8');
  reply.header('cache-control', 'no-store');
  reply.header('x-content-type-options', 'nosniff');
  reply.header('vary', 'Origin');
  if (corsOrigin) reply.header('access-control-allow-origin', corsOrigin);
  for (const [name, value] of Object.entries(reply.getHeaders())) {
    if (value !== undefined) reply.raw.setHeader(name, value);
  }
  reply.hijack();
  reply.raw.writeHead(200);
}
