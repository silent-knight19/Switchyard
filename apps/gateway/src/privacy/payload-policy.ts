import type { ValidatedDispatchRequest } from '../policies/request-validation.js';

const patterns = [
  /\b(?:sk-(?:proj-)?|AIza)[A-Za-z0-9_-]{16,}\b/g,
  /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}\b/g,
  /(?<![\w\d])(?:\d[ -]?){12,18}\d(?!\d)/g,
  /(?<!\w)(?:\+\d{1,3}[ .-]?)?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}(?!\w)/g,
];

export function redactText(text: string): { text: string; count: number } {
  let count = 0;
  // Mask without expanding the input, preserving the byte-based admission ceiling.
  for (const pattern of patterns) {
    text = text.replace(pattern, (match) => {
      count++;
      return '*'.repeat(match.length);
    });
  }
  return { text, count };
}

export function redactRequest(request: ValidatedDispatchRequest) {
  let count = 0;
  const messages = request.messages.map((message) => {
    const content = redactText(message.content);
    const name = message.name === undefined ? undefined : redactText(message.name);
    count += content.count + (name?.count ?? 0);
    return { ...message, content: content.text, ...(name ? { name: name.text } : {}) };
  });
  return { request: { ...request, messages }, count };
}

export const TRACE_CAPTURE_BYTES = 256 * 1024;

export class PayloadCapture {
  readonly requestBody: string | null;
  private responseParts: string[] = [];
  private remaining = TRACE_CAPTURE_BYTES;
  truncated = false;

  constructor(request: ValidatedDispatchRequest) {
    const json = JSON.stringify(request);
    const size = Buffer.byteLength(json);
    this.requestBody = size <= this.remaining ? json : null;
    this.truncated = this.requestBody === null;
    if (this.requestBody !== null) this.remaining -= size;
  }

  append(text: string): void {
    if (!text) return;
    const bytes = Buffer.byteLength(text);
    if (bytes <= this.remaining) {
      this.responseParts.push(text);
      this.remaining -= bytes;
      return;
    }
    this.truncated = true;
    // Keep the prefix on a Unicode code-point boundary.
    let end = 0;
    for (const character of text) {
      const size = Buffer.byteLength(character);
      if (size > this.remaining) break;
      this.remaining -= size;
      end += character.length;
    }
    if (end) this.responseParts.push(text.slice(0, end));
    this.remaining = 0;
  }

  response(redact: boolean): string | null {
    if (!this.responseParts.length) return null;
    // Omit a truncated redacted response: an incomplete suffix could hide a match.
    if (redact && this.truncated) return null;
    const text = this.responseParts.join('');
    return redact ? redactText(text).text : text;
  }
}
