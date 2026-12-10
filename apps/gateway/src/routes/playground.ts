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

const defaultPlaygroundHandler: PlaygroundChatHandler = async ({ request }, reply) => {
  if (request.stream) {
    reply.raw.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache',
      connection: 'keep-alive',
    });
    const chunk = {
      id: `chatcmpl-playground-${Date.now()}`,
      object: 'chat.completion.chunk',
      model: request.model,
      choices: [{ index: 0, delta: { role: 'assistant', content: '' }, finish_reason: 'stop' }],
    };
    reply.raw.write(`data: ${JSON.stringify(chunk)}\n\n`);
    reply.raw.write('data: [DONE]\n\n');
    reply.raw.end();
    return;
  }

  return reply.status(200).send({
    id: `chatcmpl-playground-${Date.now()}`,
    object: 'chat.completion',
    model: request.model,
    choices: [
      {
        index: 0,
        message: { role: 'assistant', content: '' },
        finish_reason: 'stop',
      },
    ],
  });
};

export async function registerPlaygroundRoutes(
  app: AppInstance,
  options: PlaygroundRoutesOptions = {},
): Promise<void> {
  const handler = options.handler ?? defaultPlaygroundHandler;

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

      const abortController = new AbortController();
      const onClose = () => {
        abortController.abort();
      };
      req.raw.on('close', onClose);

      try {
        await handler({ principal, request: parsed, signal: abortController.signal }, reply);
      } finally {
        req.raw.off('close', onClose);
      }
    },
  );
}
