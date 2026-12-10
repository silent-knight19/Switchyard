import type { FastifyReply, FastifyRequest } from 'fastify';
import type { AppInstance } from '../app.js';
import type { BrowserPrincipal } from '../auth/authorization.js';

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
  const handler = options.handler;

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
