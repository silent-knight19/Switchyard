import { describe, expect, it } from 'vitest';
import { SseParser, type SseFrame } from './sse-parser.js';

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
