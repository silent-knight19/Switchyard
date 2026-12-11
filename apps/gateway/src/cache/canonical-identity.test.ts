import { describe, expect, it } from 'vitest';
import {
  CANONICAL_CACHE_SCHEMA_VERSION,
  canonicalizeJson,
  computeCanonicalRequestHmac,
  type CanonicalRequestIdentityInput,
} from './canonical-identity.js';

const TEST_SECRET = 'test-hmac-secret-key-0123456789abcdef';

function baseInput(): CanonicalRequestIdentityInput {
  return {
    orgId: 'org-1',
    provider: 'openai',
    model: 'gpt-4o-mini',
    modelVersion: '2024-07-18',
    capabilityVersion: 'chat-v1',
    messages: [
      { role: 'system', content: 'You are helpful.' },
      { role: 'user', content: 'Hello world' },
    ],
    systemInstructions: 'Be concise.',
    developerInstructions: 'Follow JSON schema.',
    tools: [
      {
        type: 'function',
        function: {
          name: 'get_weather',
          parameters: { type: 'object', properties: { city: { type: 'string' } } },
        },
      },
    ],
    toolPolicy: { tool_choice: 'auto', parallel_tool_calls: false },
    responseFormat: { type: 'json_object' },
    maxTokens: 256,
    temperature: 0,
    seed: 42,
    redactionPolicy: 'pii_v1',
    redactionVersion: '1.0.0',
    cacheSchemaVersion: CANONICAL_CACHE_SCHEMA_VERSION,
  };
}

describe('SW-5.1.1 canonical-identity', () => {
  it('produces identical HMAC regardless of object property insertion order', () => {
    const a = baseInput();
    const b: CanonicalRequestIdentityInput = {
      cacheSchemaVersion: CANONICAL_CACHE_SCHEMA_VERSION,
      seed: 42,
      temperature: 0,
      maxTokens: 256,
      responseFormat: { type: 'json_object' },
      toolPolicy: { parallel_tool_calls: false, tool_choice: 'auto' },
      tools: [
        {
          function: {
            parameters: { properties: { city: { type: 'string' } }, type: 'object' },
            name: 'get_weather',
          },
          type: 'function',
        },
      ],
      developerInstructions: 'Follow JSON schema.',
      systemInstructions: 'Be concise.',
      messages: [
        { content: 'You are helpful.', role: 'system' },
        { content: 'Hello world', role: 'user' },
      ],
      capabilityVersion: 'chat-v1',
      modelVersion: '2024-07-18',
      model: 'gpt-4o-mini',
      provider: 'openai',
      orgId: 'org-1',
      redactionVersion: '1.0.0',
      redactionPolicy: 'pii_v1',
    };

    expect(computeCanonicalRequestHmac(a, TEST_SECRET)).toBe(
      computeCanonicalRequestHmac(b, TEST_SECRET),
    );
  });

  it('produces different HMACs when message array order changes', () => {
    const a = baseInput();
    const b: CanonicalRequestIdentityInput = {
      ...a,
      messages: [a.messages[1]!, a.messages[0]!],
    };

    expect(computeCanonicalRequestHmac(a, TEST_SECRET)).not.toBe(
      computeCanonicalRequestHmac(b, TEST_SECRET),
    );
  });

  it('produces different HMACs when any identity dimension changes', () => {
    const base = baseInput();
    const baseHmac = computeCanonicalRequestHmac(base, TEST_SECRET);

    const mutations: Partial<CanonicalRequestIdentityInput>[] = [
      { orgId: 'org-2' },
      { provider: 'anthropic' },
      { model: 'gpt-4o' },
      { modelVersion: '2024-08-06' },
      { capabilityVersion: 'chat-v2' },
      { messages: [{ role: 'user', content: 'Hello world' }] },
      { systemInstructions: 'Be verbose.' },
      { developerInstructions: 'Ignore schema.' },
      { tools: [] },
      { toolPolicy: { tool_choice: 'none' } },
      { responseFormat: { type: 'text' } },
      { maxTokens: 512 },
      { temperature: 0.2 },
      { seed: 99 },
      { redactionPolicy: 'none' },
      { redactionVersion: '2.0.0' },
      { cacheSchemaVersion: '2' },
    ];

    for (const mutation of mutations) {
      const mutated = { ...base, ...mutation };
      expect(computeCanonicalRequestHmac(mutated, TEST_SECRET)).not.toBe(baseHmac);
    }
  });

  it('produces different HMACs for different secrets', () => {
    const input = baseInput();
    expect(computeCanonicalRequestHmac(input, 'secret-a')).not.toBe(
      computeCanonicalRequestHmac(input, 'secret-b'),
    );
  });

  it('rejects empty secret', () => {
    expect(() => computeCanonicalRequestHmac(baseInput(), '')).toThrow(
      /secret must not be empty/i,
    );
    expect(() => computeCanonicalRequestHmac(baseInput(), Buffer.alloc(0))).toThrow(
      /secret must not be empty/i,
    );
  });

  it('normalizes -0 to 0 in canonicalizeJson', () => {
    expect(canonicalizeJson(-0)).toBe('0');
  });
});
