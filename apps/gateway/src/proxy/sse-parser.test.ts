import { describe, expect, it } from 'vitest';
import { assertSseContentType, SseParser, type SseFrame } from './sse-parser.js';

const encode = (text: string) => new TextEncoder().encode(text);

function parse(...chunks: Uint8Array[]) {
  const frames: SseFrame[] = [];
  const parser = new SseParser((frame) => frames.push(frame));
  for (const chunk of chunks) parser.push(chunk);
  return { frames, end: parser.finish() };
}

describe('SW-3.1.1 SSE parser', () => {
  it('emits identical frames at every byte split and with one-byte chunks', () => {
    const bytes = encode(
      '\uFEFF: 🙂\r\ndata: café\rdata:  中🙂\n\rdata\n\ndata: {"usage":3}\r\n\r\ndata: [DONE]\r\n\r\n',
    );
    const expected = {
      frames: [
        { kind: 'data', data: 'café\n 中🙂' },
        { kind: 'data', data: '' },
        { kind: 'data', data: '{"usage":3}' },
        { kind: 'done' },
      ],
      end: 'done',
    };
    expect(parse(bytes)).toEqual(expected);
    for (let split = 0; split <= bytes.length; split++) {
      expect(parse(bytes.subarray(0, split), bytes.subarray(split))).toEqual(expected);
    }
    expect(parse(...Array.from(bytes, (byte) => Uint8Array.of(byte)))).toEqual(expected);
  });

  it.each(['\n', '\r\n', '\r'])('dispatches only on blank lines with %j', (eol) => {
    const frames: SseFrame[] = [];
    const parser = new SseParser((frame) => frames.push(frame));
    parser.push(encode(['event: ignored', 'data: [DONE] ', 'data: continued', ''].join(eol)));
    expect(frames).toEqual([]);
    parser.push(encode(eol));
    expect(frames).toEqual([{ kind: 'data', data: '[DONE] \ncontinued' }]);
    expect(parser.finish()).toBe('eof');
  });

  it('strips only the initial BOM', () => {
    expect(parse(encode('\uFEFFdata: \uFEFFvalue\n\n\uFEFFdata: ignored\n\n')).frames).toEqual([
      { kind: 'data', data: '\uFEFFvalue' },
    ]);
  });

  it.each(['data: [DONE]', 'data: [DONE]\n', 'data: partial\r\n', ': partial'])(
    'rejects partial EOF in %j',
    (input) => {
      expect(() => parse(encode(input))).toThrow('PARTIAL_EOF');
    },
  );

  it.each([
    [0xc0, 0xaf],
    [0xe2, 10],
    [0xf0, 0x9f],
  ])('rejects invalid or truncated UTF-8', (...bytes) => {
    expect(() => parse(...bytes.map((byte) => Uint8Array.of(byte)))).toThrow('INVALID_UTF8');
  });

  it('allows repeated finish and rejects pushes after closing', () => {
    const parser = new SseParser(() => {});
    parser.push(encode('data: [DONE]\r\r'));
    parser.push(encode('\n'));
    expect(parser.finish()).toBe('done');
    expect(parser.finish()).toBe('done');
    expect(() => parser.push(new Uint8Array())).toThrow('PARSER_CLOSED');
  });

  it('rejects trailing input after DONE and retains the original failure', () => {
    const parser = new SseParser(() => {});
    expect(() => parser.push(encode('data: [DONE]\n\ndata: [DONE]\n\n'))).toThrow('TRAILING_DATA');
    expect(() => parser.finish()).toThrow('TRAILING_DATA');
    expect(() => parser.push(encode('data: x\n\n'))).toThrow('TRAILING_DATA');
  });

  it('bounds line and event bytes across chunks', () => {
    const line = 'data:' + 'x'.repeat(256 * 1024 - 5);
    expect(parse(encode(line), encode('\n\n')).frames).toHaveLength(1);
    expect(() => parse(encode(line), encode('é'))).toThrow('LINE_TOO_LARGE');
    const quarter = 'data:' + 'x'.repeat(256 * 1024 - 6) + '\n';
    expect(
      parse(...Array.from({ length: 4 }, () => encode(quarter)), encode('\n')).frames,
    ).toHaveLength(1);
    expect(() =>
      parse(...Array.from({ length: 4 }, () => encode(quarter)), encode('data\n')),
    ).toThrow('EVENT_TOO_LARGE');
  });
});

describe('SW-3.1.2 SSE limits', () => {
  it('applies byte limits independently of Unicode fragmentation', () => {
    const parser = new SseParser(() => {}, { maxLineBytes: 8 });
    parser.push(encode('data:é'));
    expect(() => parser.push(encode('é'))).toThrow('LINE_TOO_LARGE');
  });

  it('bounds accumulated data fields and resets the event budget on dispatch', () => {
    const frames: SseFrame[] = [];
    const parser = new SseParser((frame) => frames.push(frame), { maxEventBytes: 7 });
    parser.push(encode('data:x\n\ndata:y\n\n'));
    expect(frames).toHaveLength(2);
    parser.push(encode('data:x\n'));
    expect(() => parser.push(encode('data:y\n'))).toThrow('EVENT_TOO_LARGE');
  });

  it('counts all wire bytes and emits the same allowed prefix for every split', () => {
    const prefix = encode('\uFEFF:c\r\ndata:x\r\n\r\n');
    const wire = encode('\uFEFF:c\r\ndata:x\r\n\r\n!');
    expect(new SseParser(() => {}, { maxStreamBytes: prefix.length }).finish()).toBe('eof');
    for (let split = 0; split <= wire.length; split++) {
      const frames: SseFrame[] = [];
      const parser = new SseParser((frame) => frames.push(frame), {
        maxStreamBytes: prefix.length,
      });
      expect(() => {
        parser.push(wire.subarray(0, split));
        parser.push(wire.subarray(split));
      }).toThrow('STREAM_TOO_LARGE');
      expect(frames).toEqual([{ kind: 'data', data: 'x' }]);
      expect(() => parser.finish()).toThrow('STREAM_TOO_LARGE');
    }
    const exact = new SseParser(() => {}, { maxStreamBytes: prefix.length });
    exact.push(prefix);
    expect(exact.finish()).toBe('eof');
  });

  it.each([0, -1, Infinity, NaN, 1.5, Number.MAX_SAFE_INTEGER + 1])(
    'rejects invalid stream limits (%s)',
    (maxStreamBytes) => {
      expect(() => new SseParser(() => {}, { maxStreamBytes })).toThrow(RangeError);
    },
  );

  it('rejects buffer limits above the architecture ceilings', () => {
    expect(() => new SseParser(() => {}, { maxLineBytes: 256 * 1024 + 1 })).toThrow(RangeError);
    expect(() => new SseParser(() => {}, { maxEventBytes: 1024 * 1024 + 1 })).toThrow(RangeError);
  });

  it('accepts the SSE MIME type case-insensitively with parameters', () => {
    expect(() => assertSseContentType('Text/Event-Stream; charset="utf-8"')).not.toThrow();
  });

  it.each([
    null,
    '',
    'application/json',
    'text/event-streaming',
    'text/event-stream, text/html',
    'text/event-stream\r\nx: y',
  ])('rejects invalid or non-SSE content types (%s)', (value) => {
    expect(() => assertSseContentType(value)).toThrow('INVALID_CONTENT_TYPE');
  });
});
