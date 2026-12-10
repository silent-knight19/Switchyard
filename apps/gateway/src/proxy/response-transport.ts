import type { ServerResponse } from 'node:http';
import type { ProviderStreamEvent } from '@switchyard/shared';
import { upstreamLimits } from '../providers/https-transport.js';
import { assertSseContentType, SseParser } from './sse-parser.js';
import {
  parseNormalizedProviderReply,
  parseProviderStreamEvent,
} from '../providers/reply-schema.js';

export const MAX_JSON_REPLY_BYTES = 4 * 1024 * 1024;

export interface ProviderBody {
  readonly contentType: string;
  readonly bytes: AsyncIterable<Uint8Array>;
  /** Out-of-band transport errors can interrupt downstream backpressure. */
  readonly failure?: AbortSignal;
}

export class ResponseTransportError extends Error {
  constructor(readonly code: 'INVALID_PROVIDER_BODY' | 'BODY_TOO_LARGE' | 'CLIENT_CLOSED') {
    super(code);
    this.name = 'ResponseTransportError';
  }
}

export function withAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise((resolve, reject) => {
    const abort = () => reject(signal.reason);
    signal.addEventListener('abort', abort, { once: true });
    promise.then(resolve, reject).finally(() => signal.removeEventListener('abort', abort));
    if (signal.aborted) abort();
  });
}

async function* readBody(body: ProviderBody, signal: AbortSignal) {
  const iterator = body.bytes[Symbol.asyncIterator]();
  let ended = false;
  try {
    while (true) {
      signal.throwIfAborted();
      const inactivity = new AbortController();
      const timer = setTimeout(() => {
        inactivity.abort(new DOMException('Upstream body inactive', 'TimeoutError'));
      }, upstreamLimits.idleMs);
      const result = await withAbort(
        Promise.resolve().then(() => iterator.next()),
        AbortSignal.any([signal, inactivity.signal]),
      ).finally(() => clearTimeout(timer));
      if (result.done) {
        ended = true;
        return;
      }
      yield result.value;
    }
  } finally {
    // Cancellation is signaled separately. Cleanup cannot hold the response open
    // if an upstream iterator is still waiting on I/O.
    if (!ended && iterator.return) {
      void Promise.resolve()
        .then(() => iterator.return?.())
        .catch(() => {});
    }
  }
}

export function writeWithBackpressure(raw: ServerResponse, chunk: string, signal: AbortSignal) {
  signal.throwIfAborted();
  if (raw.destroyed || raw.writableEnded) throw new ResponseTransportError('CLIENT_CLOSED');
  if (raw.write(chunk)) return Promise.resolve();

  return new Promise<void>((resolve, reject) => {
    const cleanup = () => {
      signal.removeEventListener('abort', abort);
      raw.off('close', close);
      raw.off('error', close);
      raw.off('drain', drain);
    };
    const abort = () => {
      cleanup();
      reject(signal.reason);
    };
    const close = () => {
      cleanup();
      reject(new ResponseTransportError('CLIENT_CLOSED'));
    };
    const drain = () => {
      cleanup();
      resolve();
    };
    raw.once('close', close);
    raw.once('error', close);
    raw.once('drain', drain);
    signal.addEventListener('abort', abort, { once: true });
    if (signal.aborted) abort();
    else if (raw.destroyed || raw.writableEnded) close();
    else if (!raw.writableNeedDrain) drain();
  });
}

export async function forwardProviderStream(
  body: ProviderBody,
  signal: AbortSignal,
  emit: (event: ProviderStreamEvent) => Promise<void>,
): Promise<boolean> {
  assertSseContentType(body.contentType);
  const batch: ProviderStreamEvent[] = [];
  const parser = new SseParser((frame) => {
    if (frame.kind === 'data') batch.push(parseProviderStreamEvent(JSON.parse(frame.data)));
  });

  for await (const bytes of readBody(body, signal)) {
    // Limit decoded frames retained while a write waits for drain.
    for (let offset = 0; offset < bytes.length; offset += 4096) {
      signal.throwIfAborted();
      parser.push(bytes.subarray(offset, offset + 4096));
      for (const event of batch) {
        await emit(event);
        if (event.kind === 'error') return false;
      }
      batch.length = 0;
    }
  }
  if (parser.finish() !== 'done') throw new ResponseTransportError('INVALID_PROVIDER_BODY');
  return true;
}

export async function readJsonBody(body: ProviderBody, signal: AbortSignal): Promise<unknown> {
  if (body.contentType.split(';', 1)[0]?.trim().toLowerCase() !== 'application/json') {
    throw new ResponseTransportError('INVALID_PROVIDER_BODY');
  }
  const buffer = new Uint8Array(MAX_JSON_REPLY_BYTES);
  let size = 0;
  for await (const bytes of readBody(body, signal)) {
    if (bytes.length > buffer.length - size) throw new ResponseTransportError('BODY_TOO_LARGE');
    buffer.set(bytes, size);
    size += bytes.length;
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, size)));
}

export async function readProviderJson(body: ProviderBody, signal: AbortSignal) {
  return parseNormalizedProviderReply(await readJsonBody(body, signal));
}
