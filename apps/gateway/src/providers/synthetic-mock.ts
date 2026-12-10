import type {
  NormalizedProviderReply,
  ProviderReplyError,
  ProviderStreamEvent,
} from '@switchyard/shared';
import type {
  AttemptOutcome,
  NormalizedAttemptResult,
  ProviderDispatchRequest,
  ProviderReplyAdapter,
  SyntheticDispatcher,
} from './contracts.js';

export type SyntheticScenario = 'success' | 'failure' | 'timeout' | 'cancellation' | 'interrupted';

export interface SyntheticMockOptions {
  readonly defaultScenario?: SyntheticScenario;
  readonly tokensIn?: number;
  readonly tokensOut?: number;
  readonly actualCostMicrodollars?: bigint;
  readonly durationMs?: number;
  readonly delayMs?: number;
  readonly scenarioByRequestId?: ReadonlyMap<string, SyntheticScenario>;
  readonly scenarioByAttemptId?: ReadonlyMap<string, SyntheticScenario>;
}

/**
 * Deterministic, private synthetic provider dispatcher for Subphase 2.6.
 * Performs no external network calls.
 */
export class SyntheticMockDispatcher implements SyntheticDispatcher, ProviderReplyAdapter {
  private readonly defaultScenario: SyntheticScenario;
  private readonly tokensIn: number;
  private readonly tokensOut: number;
  private readonly actualCostMicrodollars: bigint;
  private readonly durationMs: number;
  private readonly delayMs: number;
  private readonly scenarioByRequestId: ReadonlyMap<string, SyntheticScenario> | undefined;
  private readonly scenarioByAttemptId: ReadonlyMap<string, SyntheticScenario> | undefined;

  constructor(options: SyntheticMockOptions = {}) {
    this.defaultScenario = options.defaultScenario ?? 'success';
    this.tokensIn = options.tokensIn ?? 16;
    this.tokensOut = options.tokensOut ?? 32;
    this.actualCostMicrodollars = options.actualCostMicrodollars ?? 500n;
    this.durationMs = options.durationMs ?? 12;
    this.delayMs = options.delayMs ?? 0;
    this.scenarioByRequestId = options.scenarioByRequestId;
    this.scenarioByAttemptId = options.scenarioByAttemptId;
  }

  async *stream(request: ProviderDispatchRequest): AsyncIterable<ProviderStreamEvent> {
    const reply = await this.reply(request);
    if (reply.kind === 'error') {
      yield reply;
      return;
    }
    yield { kind: 'content', text: reply.text };
    if (reply.usage) yield { kind: 'usage', usage: reply.usage };
  }

  async reply(request: ProviderDispatchRequest): Promise<NormalizedProviderReply> {
    return normalizeSyntheticReply(await this.dispatch(request));
  }

  async dispatch(request: ProviderDispatchRequest): Promise<NormalizedAttemptResult> {
    if (request.signal?.aborted) {
      return this.buildResult('client_aborted', 499, 0n, 'CLIENT_ABORTED');
    }

    if (Date.now() >= request.hardDeadlineAt.getTime()) {
      return this.buildResult('pre_token_timeout', 504, 0n, 'HARD_DEADLINE_EXCEEDED');
    }

    if (this.delayMs > 0) {
      const untilDeadline = request.hardDeadlineAt.getTime() - Date.now();
      const aborted = await waitWithAbort(
        Math.min(this.delayMs, Math.max(0, untilDeadline)),
        request.signal,
      );
      if (aborted) {
        return this.buildResult('client_aborted', 499, 0n, 'CLIENT_ABORTED');
      }
      if (this.delayMs >= untilDeadline || Date.now() >= request.hardDeadlineAt.getTime()) {
        return this.buildResult('pre_token_timeout', 504, 0n, 'HARD_DEADLINE_EXCEEDED');
      }
    }

    const scenario =
      this.scenarioByAttemptId?.get(request.attemptId) ??
      this.scenarioByRequestId?.get(request.requestId) ??
      this.defaultScenario;

    switch (scenario) {
      case 'success':
        return {
          outcome: 'completed',
          httpStatus: 200,
          tokensIn: this.tokensIn,
          tokensOut: this.tokensOut,
          durationMs: this.durationMs,
          actualCostMicrodollars: this.actualCostMicrodollars,
          errorCode: null,
        };
      case 'failure':
        return this.buildResult('pre_token_error', 502, 0n, 'SYNTHETIC_UPSTREAM_ERROR');
      case 'timeout':
        return this.buildResult('pre_token_timeout', 504, 0n, 'SYNTHETIC_UPSTREAM_TIMEOUT');
      case 'cancellation':
        return this.buildResult('client_aborted', 499, 0n, 'CLIENT_ABORTED');
      case 'interrupted':
        return {
          outcome: 'interrupted',
          httpStatus: null,
          tokensIn: null,
          tokensOut: null,
          durationMs: this.durationMs,
          actualCostMicrodollars: null,
          errorCode: 'GATEWAY_INTERRUPTED',
        };
    }
  }

  private buildResult(
    outcome: AttemptOutcome,
    httpStatus: number,
    actualCostMicrodollars: bigint,
    errorCode: string,
  ): NormalizedAttemptResult {
    return {
      outcome,
      httpStatus,
      tokensIn: 0,
      tokensOut: 0,
      durationMs: this.durationMs,
      actualCostMicrodollars,
      errorCode,
      retryableUpstream: outcome === 'pre_token_error' || outcome === 'pre_token_timeout',
    };
  }
}

function waitWithAbort(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) {
    return Promise.resolve(true);
  }
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve(false);
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve(true);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

const replyErrors: Record<Exclude<AttemptOutcome, 'completed'>, ProviderReplyError> = {
  client_aborted: 'CLIENT_ABORTED',
  pre_token_timeout: 'UPSTREAM_TIMEOUT',
  pre_token_error: 'UPSTREAM_ERROR',
  mid_stream_error: 'UPSTREAM_ERROR',
  interrupted: 'INTERRUPTED',
};

export function normalizeSyntheticReply(result: NormalizedAttemptResult): NormalizedProviderReply {
  if (result.outcome !== 'completed') {
    return { kind: 'error', code: replyErrors[result.outcome] };
  }
  return {
    kind: 'completed',
    text: 'Synthetic completion',
    ...(result.tokensIn !== null && result.tokensOut !== null
      ? { usage: { inputTokens: result.tokensIn, outputTokens: result.tokensOut } }
      : {}),
  };
}
