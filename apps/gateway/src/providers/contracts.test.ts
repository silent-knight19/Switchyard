import { describe, expect, it } from 'vitest';
import {
  createDispatchSpy,
  type NormalizedAttemptResult,
  type ProviderDispatchRequest,
  type SyntheticDispatcher,
} from './contracts.js';

describe('providers/contracts', () => {
  it('records dispatch calls and delegates to the synthetic dispatcher', async () => {
    const expected: NormalizedAttemptResult = {
      outcome: 'completed',
      httpStatus: 200,
      tokensIn: 120,
      tokensOut: 45,
      durationMs: 310,
      actualCostMicrodollars: 4200n,
      errorCode: null,
    };

    const delegate: SyntheticDispatcher = {
      async dispatch() {
        return expected;
      },
    };

    const spy = createDispatchSpy(delegate);
    const request: ProviderDispatchRequest = {
      requestId: '11111111-1111-4111-8111-111111111111',
      attemptId: '22222222-2222-4222-8222-222222222222',
      orgId: '33333333-3333-4333-8333-333333333333',
      provider: 'openai',
      model: 'gpt-4o-mini',
      hardDeadlineAt: new Date('2026-12-10T13:00:00Z'),
    };

    const result = await spy.dispatch(request);
    expect(result).toEqual(expected);
    expect(spy.calls).toHaveLength(1);
    expect(spy.calls[0]?.request).toEqual(request);
    expect(spy.calls[0]?.dispatchedAt).toBeInstanceOf(Date);

    spy.reset();
    expect(spy.calls).toHaveLength(0);
  });
});
