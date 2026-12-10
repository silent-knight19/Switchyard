import { describe, expect, it } from 'vitest';
import {
  PayloadCapture,
  redactRequest,
  redactText,
  TRACE_CAPTURE_BYTES,
} from './payload-policy.js';

const request = { model: 'mock', messages: [{ role: 'user' as const, content: 'hello' }] };

describe('payload privacy policy', () => {
  it.each([
    'alix+label@example.test',
    '+1 (415) 555-0123',
    '4111-1111-1111-1111',
    'sk-proj-1234567890abcdefghijk',
    'AIza1234567890abcdefghijk',
  ])('masks the supported fixture %s', (fixture) => {
    expect(redactText(`before ${fixture} after`)).toEqual({
      text: `before ${'*'.repeat(fixture.length)} after`,
      count: 1,
    });
  });

  it('does not mutate the validated input and redacts message names', () => {
    const source = {
      ...request,
      messages: [{ role: 'user' as const, content: 'hi', name: 'a@b.test' }],
    };
    const result = redactRequest(source);
    expect(result.count).toBe(1);
    expect(result.request.messages[0]?.name).toBe('********');
    expect(source.messages[0]?.name).toBe('a@b.test');
    expect(redactText('ticket 1234 and 2026-12-10')).toEqual({
      text: 'ticket 1234 and 2026-12-10',
      count: 0,
    });
  });

  it('counts both payloads against the cap and never cuts a UTF-8 code point', () => {
    const capture = new PayloadCapture(request);
    const remaining = TRACE_CAPTURE_BYTES - Buffer.byteLength(JSON.stringify(request));
    capture.append('x'.repeat(remaining - 2) + '😀');
    expect(capture.truncated).toBe(true);
    expect(Buffer.byteLength(capture.response(false)!)).toBe(remaining - 2);
    expect(capture.response(true)).toBeNull();
  });

  it('omits a request too large to retain as valid JSON', () => {
    const capture = new PayloadCapture({
      ...request,
      messages: [{ role: 'user', content: 'x'.repeat(TRACE_CAPTURE_BYTES) }],
    });
    expect(capture.requestBody).toBeNull();
    expect(capture.truncated).toBe(true);
  });
});
