import { Agent, request } from 'node:https';
import type { IncomingMessage } from 'node:http';
import type { TLSSocket } from 'node:tls';
import type { ProviderBody } from '../proxy/response-transport.js';

export const upstreamLimits = Object.freeze({
  connections: 8,
  headerBytes: 16 * 1024,
  connectMs: 2_000,
  headersMs: 5_000,
  firstTokenMs: 8_000,
  idleMs: 5_000,
  totalMs: 15_000,
});

type HttpsLimits = Record<
  'connections' | 'headerBytes' | 'connectMs' | 'headersMs' | 'totalMs',
  number
>;

type UpstreamFailure = 'MODEL_NOT_SUPPORTED' | 'UPSTREAM_BUSY' | 'UPSTREAM_REJECTED';

export class UpstreamTransportError extends Error {
  constructor(
    readonly code: UpstreamFailure,
    readonly httpStatus?: number,
    readonly retryAfterMs?: number,
    readonly retryableNetworkError = false,
  ) {
    super(code);
    this.name = 'UpstreamTransportError';
  }
}

export function parseRetryAfter(value: string | null | undefined): number | undefined {
  if (!value) return undefined;
  const delay = /^\d+$/.test(value) ? Number(value) * 1000 : Date.parse(value) - Date.now();
  if (!Number.isFinite(delay)) return undefined;
  return Math.min(86_400_000, Math.max(0, delay));
}

interface FixedTransportConfig {
  buildUrl: (
    payload: Readonly<Record<string, unknown>> & { model: string; stream?: boolean },
  ) => string;
  buildHeaders: (
    secret: string,
    contentType: string,
    byteLength: number,
  ) => Record<string, string | number>;
}

function createFixedHttpsTransport(
  models: ReadonlySet<string>,
  config: FixedTransportConfig,
  limits: Readonly<HttpsLimits> = upstreamLimits,
) {
  const catalog = new Set(models);
  const operatorLimits = { ...limits };
  for (const value of Object.values(operatorLimits)) {
    if (!Number.isSafeInteger(value) || value <= 0 || value > 2_147_483_647) {
      throw new RangeError('Invalid upstream transport limit');
    }
  }
  const agent = new Agent({
    maxSockets: operatorLimits.connections,
    maxTotalSockets: operatorLimits.connections,
    keepAlive: false,
    rejectUnauthorized: true,
  });
  let active = 0;

  return async function open(
    payload: Readonly<Record<string, unknown>> & { model: string; stream?: boolean },
    secret: string,
    parent: AbortSignal,
  ): Promise<ProviderBody> {
    if (!catalog.has(payload.model) || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(payload.model)) {
      throw new UpstreamTransportError('MODEL_NOT_SUPPORTED');
    }
    parent.throwIfAborted();
    if (active >= operatorLimits.connections) throw new UpstreamTransportError('UPSTREAM_BUSY');
    const data = JSON.stringify(payload);
    const signal = AbortSignal.any([parent, AbortSignal.timeout(operatorLimits.totalMs)]);
    const failure = new AbortController();
    const contentType = payload.stream ? 'text/event-stream' : 'application/json';
    const timeout = () => new DOMException('Upstream deadline exceeded', 'TimeoutError');
    const rejected = () => new UpstreamTransportError('UPSTREAM_REJECTED');
    const networkError = (error?: NodeJS.ErrnoException) => {
      if (signal.aborted && signal.reason instanceof Error) return signal.reason;
      return new UpstreamTransportError(
        'UPSTREAM_REJECTED',
        undefined,
        undefined,
        error?.code === 'ECONNRESET' || error?.code === 'ECONNREFUSED',
      );
    };

    return new Promise((resolve, reject) => {
      // Node HTTPS does not follow redirects. No request-controlled origin, path or headers.
      let outgoing: ReturnType<typeof request>;
      try {
        outgoing = request(config.buildUrl(payload), {
          method: 'POST',
          agent,
          signal,
          maxHeaderSize: operatorLimits.headerBytes,
          rejectUnauthorized: true,
          headers: config.buildHeaders(secret, contentType, Buffer.byteLength(data)),
        });
      } catch {
        reject(rejected());
        return;
      }
      active++;
      const fail = (error: Error) => {
        failure.abort(error);
        reject(error);
        outgoing.destroy();
      };
      const connectTimer = setTimeout(() => fail(timeout()), operatorLimits.connectMs);
      const headerTimer = setTimeout(() => fail(timeout()), operatorLimits.headersMs);
      outgoing.on('socket', (socket: TLSSocket) => {
        socket.once('secureConnect', () => clearTimeout(connectTimer));
      });
      outgoing.once('close', () => {
        clearTimeout(connectTimer);
        clearTimeout(headerTimer);
        active--;
      });
      outgoing.on('error', (error: NodeJS.ErrnoException) => {
        fail(networkError(error));
      });
      outgoing.once('response', (response: IncomingMessage) => {
        clearTimeout(connectTimer);
        clearTimeout(headerTimer);
        response.on('error', (error: NodeJS.ErrnoException) => fail(networkError(error)));
        const type = response.headers['content-type'];
        const encoding = response.headers['content-encoding'];
        if (
          response.statusCode !== 200 ||
          type?.split(';', 1)[0]?.trim().toLowerCase() !== contentType ||
          (encoding !== undefined && encoding !== 'identity')
        ) {
          fail(
            new UpstreamTransportError(
              'UPSTREAM_REJECTED',
              response.statusCode,
              parseRetryAfter(response.headers['retry-after']),
            ),
          );
          response.destroy();
          return;
        }
        // Only the validated media type crosses into the protocol parser.
        const bytes = (async function* () {
          try {
            for await (const chunk of response) yield chunk as Buffer;
          } catch {
            const reason: unknown = failure.signal.reason;
            throw reason instanceof Error ? reason : networkError();
          } finally {
            if (!response.complete) response.destroy();
          }
        })();
        resolve({ contentType, bytes, failure: failure.signal });
      });
      outgoing.end(data);
    });
  };
}

function bearerHeaders(secret: string, contentType: string, byteLength: number) {
  return {
    authorization: `Bearer ${secret}`,
    accept: contentType,
    'content-type': 'application/json',
    'content-length': byteLength,
    'accept-encoding': 'identity',
  };
}

/** Fixed destination for the OpenAI adapter. Only validated catalog IDs belong here. */
export function createOpenAiTransport(
  models: ReadonlySet<string>,
  limits: Readonly<HttpsLimits> = upstreamLimits,
) {
  return createFixedHttpsTransport(
    models,
    {
      buildUrl: () => 'https://api.openai.com/v1/chat/completions',
      buildHeaders: bearerHeaders,
    },
    limits,
  );
}

/** Fixed destination for the Groq adapter. Only validated catalog IDs belong here. */
export function createGroqTransport(
  models: ReadonlySet<string>,
  limits: Readonly<HttpsLimits> = upstreamLimits,
) {
  return createFixedHttpsTransport(
    models,
    {
      buildUrl: () => 'https://api.groq.com/openai/v1/chat/completions',
      buildHeaders: bearerHeaders,
    },
    limits,
  );
}

/** Fixed destination for the Google Gemini adapter. Only validated catalog IDs belong here. */
export function createGeminiTransport(
  models: ReadonlySet<string>,
  limits: Readonly<HttpsLimits> = upstreamLimits,
) {
  return createFixedHttpsTransport(
    models,
    {
      buildUrl: ({ model, stream }) =>
        `https://generativelanguage.googleapis.com/v1beta/models/${model}:${
          stream ? 'streamGenerateContent?alt=sse' : 'generateContent'
        }`,
      buildHeaders: (secret, contentType, byteLength) => ({
        'x-goog-api-key': secret,
        accept: contentType,
        'content-type': 'application/json',
        'content-length': byteLength,
        'accept-encoding': 'identity',
      }),
    },
    limits,
  );
}
