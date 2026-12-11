import { randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { NormalizedProviderReply, ProviderStreamEvent } from '@switchyard/shared';
import type { AppInstance } from '../app.js';
import type { BrowserPrincipal } from '../auth/authorization.js';
import type { OpenSyntheticResponse } from '../proxy/chat-transport.js';
import {
  forwardProviderStream,
  readProviderJson,
  withAbort,
  writeWithBackpressure,
} from '../proxy/response-transport.js';
import { upstreamLimits } from '../providers/https-transport.js';
import {
  AdmissionRejectedError,
  type AdmissionOrchestrator,
} from '../services/admission-orchestrator.js';
import { PolicyError } from '../policies/ip-throttle.js';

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
}

export function createPlaygroundChatHandler(
  admission: Pick<AdmissionOrchestrator, 'admitAndDispatch'>,
  open: OpenSyntheticResponse,
): PlaygroundChatHandler {
  return async ({ principal, request, signal }, reply) => {
    const wantsStream = request.stream === true;
    const stopAt = new Date(Date.now() + upstreamLimits.totalMs);
    const id = `chatcmpl-${randomUUID()}`;
    const created = Math.floor(Date.now() / 1000);
    let model = request.model;
    let streamStarted = false;
    let finalUsage: Extract<ProviderStreamEvent, { kind: 'usage' }> | undefined;
    let attemptUsage: { inputTokens: number; outputTokens: number } | undefined;
    let json: NormalizedProviderReply | undefined;

    const startStream = () => {
      if (streamStarted) return;
      streamStarted = true;
      reply.hijack();
      reply.raw.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-transform',
        connection: 'keep-alive',
      });
    };

    const writeEvent = (event: ProviderStreamEvent, eventSignal: AbortSignal) => {
      startStream();
      const chunk = { id, created, model, object: 'chat.completion.chunk' };
      const data =
        event.kind === 'error'
          ? { error: { code: event.code } }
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
            : {
                ...chunk,
                choices: [{ index: 0, delta: { content: event.text }, finish_reason: null }],
              };
      return writeWithBackpressure(reply.raw, `data: ${JSON.stringify(data)}\n\n`, eventSignal);
    };

    try {
      await admission.admitAndDispatch(
        {
          principal: {
            type: 'virtual_key',
            keyId: `playground:${principal.userId}`,
            orgId: principal.orgId,
            keyPolicy: {
              allowedModels: [request.model],
              rpmLimit: 60,
              tpmLimit: 100_000,
              concurrentStreamLimit: 4,
              exactCacheEnabled: false,
              semanticCacheEnabled: false,
              piiRedactionEnabled: false,
              storePayloads: false,
            },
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
            const parent = dispatchRequest.signal ?? signal;
            parent.throwIfAborted();
            const body = await withAbort(
              open({ ...dispatchRequest, signal: parent }, wantsStream),
              parent,
            );
            const bodySignal = body.failure ? AbortSignal.any([parent, body.failure]) : parent;
            let sawContent = false;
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
          },
        },
      );

      if (wantsStream) {
        if (finalUsage) {
          await writeEvent(finalUsage, signal);
        }
        startStream();
        await writeWithBackpressure(reply.raw, 'data: [DONE]\n\n', signal);
        reply.raw.end();
        return;
      }

      const text = json?.kind === 'completed' ? json.text : '';
      const usage = finalUsage?.usage ?? attemptUsage;
      return reply.status(200).send({
        id,
        object: 'chat.completion',
        created,
        model,
        choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: 'stop' }],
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
): Promise<void> {
  const resolveHandler = (): PlaygroundChatHandler | undefined =>
    options.handler ??
    (options.admission && options.open
      ? createPlaygroundChatHandler(options.admission, options.open)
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
