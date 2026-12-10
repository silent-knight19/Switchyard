const MAX_RECORDED_SCOPES = 256;

function recordBounded<T>(map: Map<string, T>, key: string, value: T): void {
  if (!map.has(key) && map.size >= MAX_RECORDED_SCOPES) {
    const keys = map.keys();
    const first = keys.next().value;
    const oldest = first === 'global' ? keys.next().value : first;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, value);
}

export type AccountingGateStateValue = 'ready' | 'recovering' | 'closed';

export interface RecoveryDurationStats {
  count: number;
  lastDurationMs: number;
  maxDurationMs: number;
  totalDurationMs: number;
}

export interface AccountingMetricsSnapshot {
  budgetEquationDriftMicrodollars: Record<string, bigint>;
  pendingSettlementAgeMs: number;
  expiredHoldTotalMicrodollars: Record<string, bigint>;
  recoveryDurationMs: RecoveryDurationStats;
  recoveryFailuresTotal: Record<string, number>;
  accountingGateState: Record<string, AccountingGateStateValue>;
}

/**
 * Internal instrumentation registry for essential accounting and recovery metrics.
 * No external dashboard or SaaS exporter is included.
 */
export class AccountingMetricsRegistry {
  private readonly budgetDrift = new Map<string, bigint>();
  private pendingSettlementAgeMs = 0;
  private readonly expiredHoldTotals = new Map<string, bigint>();
  private recoveryCount = 0;
  private lastRecoveryDurationMs = 0;
  private maxRecoveryDurationMs = 0;
  private totalRecoveryDurationMs = 0;
  private readonly recoveryFailures = new Map<string, number>();
  private readonly gateStates = new Map<string, AccountingGateStateValue>();

  private scopeKey(orgId: string, billingPeriod: string): string {
    return `${orgId}:${billingPeriod}`;
  }

  public recordBudgetEquationDrift(
    orgId: string,
    billingPeriod: string,
    driftMicrodollars: bigint,
  ): void {
    recordBounded(this.budgetDrift, this.scopeKey(orgId, billingPeriod), driftMicrodollars);
  }

  public recordPendingSettlementAgeMs(ageMs: number): void {
    this.pendingSettlementAgeMs = Math.max(0, ageMs);
  }

  public recordExpiredHoldTotal(
    orgId: string,
    billingPeriod: string,
    totalMicrodollars: bigint,
  ): void {
    recordBounded(this.expiredHoldTotals, this.scopeKey(orgId, billingPeriod), totalMicrodollars);
  }

  public recordRecoveryDurationMs(durationMs: number): void {
    const safeDuration = Math.max(0, durationMs);
    this.recoveryCount += 1;
    this.lastRecoveryDurationMs = safeDuration;
    if (safeDuration > this.maxRecoveryDurationMs) {
      this.maxRecoveryDurationMs = safeDuration;
    }
    this.totalRecoveryDurationMs += safeDuration;
  }

  public incrementRecoveryFailure(reason: string): void {
    const current = this.recoveryFailures.get(reason) ?? 0;
    recordBounded(this.recoveryFailures, reason, current + 1);
  }

  public setAccountingGateState(scope: string, state: AccountingGateStateValue): void {
    recordBounded(this.gateStates, scope, state);
  }

  public snapshot(): AccountingMetricsSnapshot {
    return {
      budgetEquationDriftMicrodollars: Object.fromEntries(this.budgetDrift),
      pendingSettlementAgeMs: this.pendingSettlementAgeMs,
      expiredHoldTotalMicrodollars: Object.fromEntries(this.expiredHoldTotals),
      recoveryDurationMs: {
        count: this.recoveryCount,
        lastDurationMs: this.lastRecoveryDurationMs,
        maxDurationMs: this.maxRecoveryDurationMs,
        totalDurationMs: this.totalRecoveryDurationMs,
      },
      recoveryFailuresTotal: Object.fromEntries(this.recoveryFailures),
      accountingGateState: Object.fromEntries(this.gateStates),
    };
  }
}
