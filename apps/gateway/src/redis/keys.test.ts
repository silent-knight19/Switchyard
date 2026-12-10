import { describe, expect, it } from 'vitest';
import {
  allGenerationKeyNames,
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
  RedisGateError,
  validateBillingPeriod,
  validateGenerationId,
  validateOrgId,
} from './keys.js';

describe('Redis key layout and validation', () => {
  const orgId = '11111111-2222-3333-4444-555555555555';
  const period = '2026-12';
  const gen = 'gen-1700000000-abcd1234';

  it('defines global admission keys', () => {
    expect(GLOBAL_ADMISSION_GATE_KEY).toBe('gateway:admission_gate');
    expect(GLOBAL_ADMISSION_GENERATION_KEY).toBe('gateway:admission_generation');
  });

  it('builds org-period control keys', () => {
    expect(orgPeriodControlKeys(orgId, period)).toEqual({
      activeGeneration: `${orgId}:${period}:active_generation`,
      budgetGate: `${orgId}:${period}:budget_gate`,
    });
  });

  it('builds generation-scoped org-period keys', () => {
    const keys = orgPeriodGenerationKeys(orgId, period, gen);
    expect(keys).toEqual({
      settledSpend: `${orgId}:${period}:${gen}:settled_spend`,
      attemptState: `${orgId}:${period}:${gen}:attempt_state`,
      resExp: `${orgId}:${period}:${gen}:res_exp`,
      resAmt: `${orgId}:${period}:${gen}:res_amt`,
      resOwner: `${orgId}:${period}:${gen}:res_owner`,
      resTotal: `${orgId}:${period}:${gen}:res_total`,
      expiredHoldTotal: `${orgId}:${period}:${gen}:expired_hold_total`,
      pendingSettle: `${orgId}:${period}:${gen}:pending_settle`,
      pendingTotal: `${orgId}:${period}:${gen}:pending_total`,
      appliedAdjustments: `${orgId}:${period}:${gen}:applied_adjustments`,
    });
    expect(allGenerationKeyNames(keys)).toHaveLength(10);
  });

  it('rejects invalid orgId, billingPeriod, and generationId', () => {
    expect(() => validateOrgId('not-a-uuid')).toThrow();
    expect(() => validateBillingPeriod('2026-13')).toThrow();
    expect(() => validateBillingPeriod('2026-00')).toThrow();
    expect(() => validateGenerationId('')).toThrow();
    expect(() => validateGenerationId('bad:gen')).toThrow();
  });

  it('exposes explicit FENCED, RECOVERY_REQUIRED, and NEEDS_HYDRATION error codes', () => {
    const fenced = new RedisGateError('FENCED', 'fenced');
    const recovery = new RedisGateError('RECOVERY_REQUIRED', 'recover');
    const hydrate = new RedisGateError('NEEDS_HYDRATION', 'hydrate');

    expect(fenced.code).toBe('FENCED');
    expect(recovery.code).toBe('RECOVERY_REQUIRED');
    expect(hydrate.code).toBe('NEEDS_HYDRATION');
  });
});
