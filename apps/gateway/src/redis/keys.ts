const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BILLING_PERIOD_REGEX = /^\d{4}-(0[1-9]|1[0-2])$/;
const GENERATION_ID_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;

export const GLOBAL_ADMISSION_GATE_KEY = 'gateway:admission_gate' as const;
export const GLOBAL_REBUILD_REQUEST_KEY = 'gateway:admission_rebuild_request' as const;
export const GLOBAL_ADMISSION_GENERATION_KEY = 'gateway:admission_generation' as const;

export type AdmissionGateState = 'ready' | 'recovering';

export type RedisGateErrorCode = 'FENCED' | 'RECOVERY_REQUIRED' | 'NEEDS_HYDRATION';

/**
 * Explicit fail-closed error for Redis admission gate and generation checks.
 */
export class RedisGateError extends Error {
  public readonly code: RedisGateErrorCode;

  constructor(code: RedisGateErrorCode, message: string) {
    super(message);
    this.name = 'RedisGateError';
    this.code = code;
  }
}

export interface OrgPeriodControlKeys {
  readonly activeGeneration: string;
  readonly budgetGate: string;
}

export interface OrgPeriodGenerationKeys {
  readonly settledSpend: string;
  readonly attemptState: string;
  readonly resExp: string;
  readonly resAmt: string;
  readonly resOwner: string;
  readonly resTotal: string;
  readonly expiredHoldTotal: string;
  readonly pendingSettle: string;
  readonly pendingTotal: string;
  readonly appliedAdjustments: string;
}

export function validateOrgId(orgId: string): string {
  if (!UUID_REGEX.test(orgId)) {
    throw new Error(`Invalid organization ID for Redis key: "${orgId}"`);
  }
  return orgId.toLowerCase();
}

export function validateBillingPeriod(billingPeriod: string): string {
  if (!BILLING_PERIOD_REGEX.test(billingPeriod)) {
    throw new Error(`Invalid billing period for Redis key: "${billingPeriod}" (expected YYYY-MM)`);
  }
  return billingPeriod;
}

export function validateGenerationId(generation: string): string {
  if (!GENERATION_ID_REGEX.test(generation)) {
    throw new Error(`Invalid generation ID for Redis key: "${generation}"`);
  }
  return generation;
}

export function orgPeriodControlKeys(orgId: string, billingPeriod: string): OrgPeriodControlKeys {
  const org = validateOrgId(orgId);
  const period = validateBillingPeriod(billingPeriod);
  const prefix = `${org}:${period}`;
  return {
    activeGeneration: `${prefix}:active_generation`,
    budgetGate: `${prefix}:budget_gate`,
  };
}

export function orgPeriodGenerationKeys(
  orgId: string,
  billingPeriod: string,
  generation: string,
): OrgPeriodGenerationKeys {
  const org = validateOrgId(orgId);
  const period = validateBillingPeriod(billingPeriod);
  const gen = validateGenerationId(generation);
  const prefix = `${org}:${period}:${gen}`;
  return {
    settledSpend: `${prefix}:settled_spend`,
    attemptState: `${prefix}:attempt_state`,
    resExp: `${prefix}:res_exp`,
    resAmt: `${prefix}:res_amt`,
    resOwner: `${prefix}:res_owner`,
    resTotal: `${prefix}:res_total`,
    expiredHoldTotal: `${prefix}:expired_hold_total`,
    pendingSettle: `${prefix}:pending_settle`,
    pendingTotal: `${prefix}:pending_total`,
    appliedAdjustments: `${prefix}:applied_adjustments`,
  };
}

export function allGenerationKeyNames(keys: OrgPeriodGenerationKeys): string[] {
  return [
    keys.settledSpend,
    keys.attemptState,
    keys.resExp,
    keys.resAmt,
    keys.resOwner,
    keys.resTotal,
    keys.expiredHoldTotal,
    keys.pendingSettle,
    keys.pendingTotal,
    keys.appliedAdjustments,
  ];
}
