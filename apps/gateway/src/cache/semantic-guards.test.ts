import { describe, expect, it } from 'vitest';
import {
  computeSemanticContextHash,
  evaluateSemanticEligibility,
  passesHardNegativeGuards,
  type SemanticContextHashInput,
} from './semantic-guards';

describe('computeSemanticContextHash', () => {
  const baseInput: SemanticContextHashInput = {
    orgId: 'org-1',
    provider: 'openai',
    model: 'gpt-4o',
    modelVersion: '2024-08-06',
    systemInstructions: { role: 'system', text: 'Be concise.' },
    generationParams: { temperature: 0, topP: 1 },
    maxTokens: 512,
    responseFormat: { type: 'json_object' },
    tools: [{ name: 'lookup', params: { a: 1, b: 2 } }],
    redactionPolicy: 'strict-v1',
    embeddingModelVersion: 'text-embedding-3-small-v1',
    cacheSchemaVersion: '1',
  };

  it('produces identical hashes regardless of nested object key order', () => {
    const reordered: SemanticContextHashInput = {
      ...baseInput,
      systemInstructions: { text: 'Be concise.', role: 'system' },
      generationParams: { topP: 1, temperature: 0 },
      tools: [{ params: { b: 2, a: 1 }, name: 'lookup' }],
    };
    expect(computeSemanticContextHash(baseInput, 'secret-key')).toBe(
      computeSemanticContextHash(reordered, 'secret-key'),
    );
  });

  it('changes hash when any context field changes', () => {
    const baseline = computeSemanticContextHash(baseInput, 'secret-key');
    const mutations: Partial<SemanticContextHashInput>[] = [
      { orgId: 'org-2' },
      { provider: 'anthropic' },
      { model: 'gpt-4o-mini' },
      { modelVersion: '2024-11-20' },
      { systemInstructions: { role: 'system', text: 'Be verbose.' } },
      { generationParams: { temperature: 0, topP: 0.9 } },
      { maxTokens: 1024 },
      { responseFormat: { type: 'text' } },
      { tools: [{ name: 'search', params: { a: 1, b: 2 } }] },
      { redactionPolicy: 'relaxed-v1' },
      { embeddingModelVersion: 'text-embedding-3-large-v1' },
      { cacheSchemaVersion: '2' },
    ];

    for (const mutation of mutations) {
      expect(computeSemanticContextHash({ ...baseInput, ...mutation }, 'secret-key')).not.toBe(
        baseline,
      );
    }
  });

  it('throws when secret is empty', () => {
    expect(() => computeSemanticContextHash(baseInput, '')).toThrow();
    expect(() => computeSemanticContextHash(baseInput, Buffer.alloc(0))).toThrow();
  });
});

describe('evaluateSemanticEligibility', () => {
  const validCtx = {
    semanticCacheEnabled: true,
    storePayloads: true,
    isSingleTurn: true,
    isTextOnly: true,
    temperature: 0,
  };

  it('allows eligible single-turn text-only deterministic requests', () => {
    expect(evaluateSemanticEligibility(validCtx)).toEqual({ eligible: true });
    expect(
      evaluateSemanticEligibility({
        ...validCtx,
        temperature: 0.7,
        seed: 42,
        seedSupported: true,
      }),
    ).toEqual({ eligible: true });
  });

  it('rejects when semanticCacheEnabled or storePayloads is not true', () => {
    expect(evaluateSemanticEligibility({ ...validCtx, semanticCacheEnabled: false })).toEqual({
      eligible: false,
      reason: 'semantic_cache_disabled',
    });
    expect(evaluateSemanticEligibility({ ...validCtx, storePayloads: false })).toEqual({
      eligible: false,
      reason: 'store_payloads_disabled',
    });
  });

  it('rejects when Cache-Control includes no-store', () => {
    expect(
      evaluateSemanticEligibility({ ...validCtx, cacheControlHeader: 'max-age=0, No-Store' }),
    ).toEqual({ eligible: false, reason: 'cache_control_no_store' });
    expect(
      evaluateSemanticEligibility({ ...validCtx, cacheControlHeader: ['private', 'no-store'] }),
    ).toEqual({ eligible: false, reason: 'cache_control_no_store' });
  });

  it('rejects multi-turn or non-text requests', () => {
    expect(evaluateSemanticEligibility({ ...validCtx, isSingleTurn: false })).toEqual({
      eligible: false,
      reason: 'multi_turn_not_supported',
    });
    expect(evaluateSemanticEligibility({ ...validCtx, isTextOnly: false })).toEqual({
      eligible: false,
      reason: 'non_text_payload',
    });
  });

  it('rejects non-deterministic sampling', () => {
    expect(evaluateSemanticEligibility({ ...validCtx, temperature: 0.5 })).toEqual({
      eligible: false,
      reason: 'non_deterministic_sampling',
    });
    expect(
      evaluateSemanticEligibility({
        ...validCtx,
        temperature: 0.5,
        seed: 42,
        seedSupported: false,
      }),
    ).toEqual({ eligible: false, reason: 'non_deterministic_sampling' });
  });
});

describe('passesHardNegativeGuards', () => {
  it('passes paraphrases with identical factual and structural tokens', () => {
    expect(
      passesHardNegativeGuards(
        'How do I reset my password in v2.1.0?',
        'What are the steps to reset my password for v2.1.0?',
      ),
    ).toBe(true);
    expect(
      passesHardNegativeGuards(
        'Summarize the Q4 report for $100k budget.',
        'Please provide a summary of the Q4 report with a $100k budget.',
      ),
    ).toBe(true);
  });

  it('rejects differences in numbers and quantities/units', () => {
    expect(passesHardNegativeGuards('Retry 3 times', 'Retry 5 times')).toBe(false);
    expect(passesHardNegativeGuards('Timeout is 500ms', 'Timeout is 500s')).toBe(false);
    expect(passesHardNegativeGuards('Limit to 10kg', 'Limit to 10lb')).toBe(false);
  });

  it('rejects differences in dates and monetary values', () => {
    expect(passesHardNegativeGuards('Report for 2026-01-15', 'Report for 2026-01-16')).toBe(false);
    expect(passesHardNegativeGuards('Meeting on Jan 15, 2026', 'Meeting on Jan 16, 2026')).toBe(
      false,
    );
    expect(passesHardNegativeGuards('Price is $100', 'Price is $200')).toBe(false);
    expect(passesHardNegativeGuards('Price is USD 50', 'Price is EUR 50')).toBe(false);
  });

  it('rejects differences in UUIDs, file paths, URLs, code symbols, and versions', () => {
    expect(
      passesHardNegativeGuards(
        'Fetch 550e8400-e29b-41d4-a716-446655440000',
        'Fetch 550e8400-e29b-41d4-a716-446655440001',
      ),
    ).toBe(false);
    expect(
      passesHardNegativeGuards('Read /etc/nginx/nginx.conf', 'Read /etc/nginx/mime.types'),
    ).toBe(false);
    expect(
      passesHardNegativeGuards(
        'Call https://api.example.com/v1/users',
        'Call https://api.example.com/v1/orders',
      ),
    ).toBe(false);
    expect(
      passesHardNegativeGuards('Update `getUserId` function', 'Update `getOrderId` function'),
    ).toBe(false);
    expect(passesHardNegativeGuards('Upgrade to v1.2.3', 'Upgrade to v1.2.4')).toBe(false);
  });

  it('rejects differences in negation', () => {
    expect(
      passesHardNegativeGuards('Include archived items', 'Do not include archived items'),
    ).toBe(false);
    expect(passesHardNegativeGuards('Never retry on 400', 'Retry on 400')).toBe(false);
    expect(passesHardNegativeGuards('Run with no cache', 'Run with cache')).toBe(false);
    expect(passesHardNegativeGuards('Deploy without tests', 'Deploy with tests')).toBe(false);
  });

  it('rejects opposite instructions', () => {
    expect(passesHardNegativeGuards('Enable dark mode', 'Disable dark mode')).toBe(false);
    expect(passesHardNegativeGuards('Sort results asc', 'Sort results desc')).toBe(false);
    expect(passesHardNegativeGuards('Include metadata', 'Exclude metadata')).toBe(false);
    expect(passesHardNegativeGuards('Allow guest access', 'Deny guest access')).toBe(false);
    expect(passesHardNegativeGuards('Add user to group', 'Remove user from group')).toBe(false);
  });
});
