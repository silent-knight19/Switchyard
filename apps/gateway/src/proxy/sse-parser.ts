const MAX_LINE_BYTES = 256 * 1024;
const MAX_EVENT_BYTES = 1024 * 1024;

export type SseFrame = { readonly kind: 'data'; readonly data: string } | { readonly kind: 'done' };

export type SseParseErrorCode =
  | 'INVALID_UTF8'
  | 'PARTIAL_EOF'
  | 'TRAILING_DATA'
  | 'PARSER_CLOSED'
  | 'LINE_TOO_LARGE'
  | 'EVENT_TOO_LARGE';

export class SseParseError extends Error {
  constructor(readonly code: SseParseErrorCode) {
    super(code);
    this.name = 'SseParseError';
  }
}

/**
 * Synchronously emits data frames and the exact [DONE] sentinel. Data is opaque
 * to the parser, including usage JSON. Callers retain ownership of input chunks.
 *
 * finish() validates UTF-8 and accepts EOF at a frame boundary, returning
 * 'done' if the sentinel was dispatched and 'eof' otherwise. A partial line or
 * undispatched data fails. Successful finish is idempotent. Only the LF paired
 * with a terminal CR may follow [DONE]. Failures from parsing or the receiver
 * are sticky. A receiver must not re-enter the parser.
 */
export class SseParser {
  private readonly decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  private readonly lineParts: string[] = [];
  private readonly dataFields: string[] = [];
  private lineBytes = 0;
  private eventBytes = 0;
  private firstLine = true;
  private skipLf = false;
  private done = false;
  private busy = false;
  private finished = false;
  private failure: { error: unknown } | undefined;

  constructor(private readonly emit: (frame: SseFrame) => void) {}

  push(chunk: Uint8Array): void {
    this.run(() => {
      if (this.finished) throw new SseParseError('PARSER_CLOSED');
      let index = 0;
      while (index < chunk.length) {
        if (this.skipLf) {
          this.skipLf = false;
          if (chunk[index] === 10) index++;
          if (index === chunk.length) break;
        }
        if (this.done) throw new SseParseError('TRAILING_DATA');
        const start = index;
        while (index < chunk.length && chunk[index] !== 10 && chunk[index] !== 13) {
          if (++index - start + this.lineBytes > MAX_LINE_BYTES) {
            throw new SseParseError('LINE_TOO_LARGE');
          }
        }
        this.append(chunk.subarray(start, index));
        if (index < chunk.length) {
          this.skipLf = chunk[index++] === 13;
          this.endLine();
        }
      }
    });
  }

  finish(): 'done' | 'eof' {
    return this.run(() => {
      if (!this.finished) {
        this.decode();
        const onlyBom = this.firstLine && this.lineParts.join('') === '\uFEFF';
        if ((this.lineBytes && !onlyBom) || this.dataFields.length) {
          throw new SseParseError('PARTIAL_EOF');
        }
        this.finished = true;
      }
      return this.done ? 'done' : 'eof';
    });
  }

  private run<T>(operation: () => T): T {
    if (this.failure) throw this.failure.error;
    if (this.busy) throw new Error('SSE parser cannot be re-entered');
    this.busy = true;
    try {
      return operation();
    } catch (error) {
      this.failure = { error };
      throw error;
    } finally {
      this.busy = false;
    }
  }

  private decode(bytes?: Uint8Array): string {
    try {
      return bytes ? this.decoder.decode(bytes, { stream: true }) : this.decoder.decode();
    } catch {
      throw new SseParseError('INVALID_UTF8');
    }
  }

  private append(bytes: Uint8Array): void {
    if (!bytes.length) return;
    this.lineBytes += bytes.length;
    if (this.lineBytes > MAX_LINE_BYTES) throw new SseParseError('LINE_TOO_LARGE');
    const part = this.decode(bytes);
    if (part) this.lineParts.push(part);
  }

  private endLine(): void {
    this.decode();
    let line = this.lineParts.join('');
    const bytes = this.lineBytes;
    this.lineParts.length = 0;
    this.lineBytes = 0;
    if (this.firstLine) {
      this.firstLine = false;
      if (line.startsWith('\uFEFF')) line = line.slice(1);
    }

    if (!line) {
      if (!this.dataFields.length) return;
      const data = this.dataFields.join('\n');
      this.dataFields.length = 0;
      this.eventBytes = 0;
      this.done = data === '[DONE]';
      this.emit(this.done ? { kind: 'done' } : { kind: 'data', data });
      return;
    }

    const colon = line.indexOf(':');
    if ((colon < 0 ? line : line.slice(0, colon)) !== 'data') return;
    this.eventBytes += bytes + 1;
    if (this.eventBytes > MAX_EVENT_BYTES) throw new SseParseError('EVENT_TOO_LARGE');
    const value = colon < 0 ? '' : line.slice(colon + 1);
    this.dataFields.push(value.startsWith(' ') ? value.slice(1) : value);
  }
}
