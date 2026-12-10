import type { Redis } from 'ioredis';
export const MAX_MICRODOLLARS = 1_000_000_000_000_000n;
export type Microdollars = bigint;
export type RedisAttemptState =
  'NONE' | 'RESERVED_ACTIVE' | 'LEASE_EXPIRED_HOLD' | 'PENDING_SETTLE' | 'ACKED' | 'CANCELLED';
export type AttemptOutcome = 'succeeded' | 'failed' | 'aborted' | 'interrupted' | 'cancelled';

function serializeMicrodollars(value: Microdollars): string {
  if (typeof value !== 'bigint' || value < 0n || value > MAX_MICRODOLLARS) {
    throw new Error(`Microdollar value ${String(value)} is out of bounds`);
  }
  return value.toString(10);
}
import {
  GLOBAL_ADMISSION_GATE_KEY,
  GLOBAL_ADMISSION_GENERATION_KEY,
  orgPeriodControlKeys,
  orgPeriodGenerationKeys,
  RedisGateError,
} from '../redis/keys.js';

export type ReserveStatus =
  | 'RESERVED'
  | 'REJECTED_BUDGET'
  | 'DUPLICATE'
  | 'NEEDS_HYDRATION'
  | 'RECOVERY_REQUIRED'
  | 'FENCED'
  | 'INVALID_KEY_TYPE'
  | 'INVALID_ARGS';

export interface ReserveResult {
  status: ReserveStatus;
  attemptState?: RedisAttemptState;
  expiresAtMs?: number;
}

export type RenewLeaseStatus =
  | 'RENEWED'
  | 'EXPIRED'
  | 'MISSING'
  | 'NOOP'
  | 'NEEDS_HYDRATION'
  | 'RECOVERY_REQUIRED'
  | 'FENCED'
  | 'INVALID_KEY_TYPE'
  | 'INVALID_ARGS';

export interface RenewLeaseResult {
  status: RenewLeaseStatus;
  attemptState?: RedisAttemptState;
  expiresAtMs?: number;
}

export type ExpireLeaseStatus =
  'OK' | 'NEEDS_HYDRATION' | 'RECOVERY_REQUIRED' | 'FENCED' | 'INVALID_KEY_TYPE' | 'INVALID_ARGS';

export interface ExpireLeaseResult {
  status: ExpireLeaseStatus;
  expiredCount: number;
}

export type CompleteStreamStatus =
  | 'PENDING_SETTLE'
  | 'NOOP'
  | 'INVARIANT_VIOLATION'
  | 'NEEDS_HYDRATION'
  | 'RECOVERY_REQUIRED'
  | 'FENCED'
  | 'INVALID_KEY_TYPE'
  | 'INVALID_ARGS';

export interface CompleteStreamResult {
  status: CompleteStreamStatus;
  attemptState?: RedisAttemptState;
}

export type AckLedgerStatus =
  | 'ACKED'
  | 'NOOP'
  | 'INVARIANT_VIOLATION'
  | 'NEEDS_HYDRATION'
  | 'RECOVERY_REQUIRED'
  | 'FENCED'
  | 'INVALID_KEY_TYPE'
  | 'INVALID_ARGS';

export interface AckLedgerResult {
  status: AckLedgerStatus;
  attemptState?: RedisAttemptState;
}

export type CancelReservationStatus =
  | 'CANCELLED'
  | 'NOOP'
  | 'REJECTED'
  | 'NEEDS_HYDRATION'
  | 'RECOVERY_REQUIRED'
  | 'FENCED'
  | 'INVALID_KEY_TYPE'
  | 'INVALID_ARGS';

export interface CancelReservationResult {
  status: CancelReservationStatus;
  attemptState?: RedisAttemptState;
}

export interface AllowlistedCompletionMetadata {
  outcome: AttemptOutcome;
  effectiveCost: Microdollars;
  ledgerOutcome?:
    | 'completed'
    | 'client_aborted'
    | 'pre_token_timeout'
    | 'pre_token_error'
    | 'mid_stream_error'
    | 'interrupted';
  actualCost?: bigint;
  durationMs?: number;
  httpStatus?: number;
  model?: string;
  provider?: string;
  inputTokens?: number;
  outputTokens?: number;
}

export type CancelProof =
  | {
      mode: 'ROLLBACK';
      pgAdmissionRolledBack: true;
    }
  | {
      mode: 'OLD_EPOCH_FENCED';
      reservationEpoch: bigint;
      oldEpochFenced: true;
      oldProcessConfirmedStopped: true;
      deadlineAndGraceElapsed: true;
      pgAttemptRowVerifiedAbsent: true;
    };

export interface AccountingContext {
  orgId: string;
  billingPeriod: string;
  orgGeneration: string;
  globalGeneration: string;
}

const LUA_PREFLIGHT_HELPERS = `
local MAX_MICRODOLLARS = ${MAX_MICRODOLLARS.toString(10)}

local function check_type(key, expected)
  local t = redis.call('TYPE', key).ok
  if t ~= 'none' and t ~= expected then
    return false
  end
  return true
end

local function parse_nonneg_int(str)
  if type(str) ~= 'string' or (str ~= '0' and not string.match(str, '^[1-9]%d*$')) then
    return nil
  end
  local n = tonumber(str)
  if n == nil or n < 0 or n > MAX_MICRODOLLARS or math.floor(n) ~= n then
    return nil
  end
  return n
end

local function read_counter(key)
  local val = redis.call('GET', key)
  return parse_nonneg_int(val)
end

local function preflight_keys_and_gates(KEYS, expected_global_gen, expected_org_gen)
  -- KEYS:
  -- 1: global_gate, 2: global_gen, 3: org_active_gen, 4: org_budget_gate,
  -- 5: settled_spend, 6: attempt_state, 7: res_exp, 8: res_amt,
  -- 9: res_total, 10: expired_hold_total, 11: pending_settle, 12: pending_total, 13: res_owner
  if not check_type(KEYS[1], 'string') or not check_type(KEYS[2], 'string')
     or not check_type(KEYS[3], 'string') or not check_type(KEYS[4], 'string')
     or not check_type(KEYS[5], 'string') or not check_type(KEYS[6], 'hash')
     or not check_type(KEYS[7], 'zset') or not check_type(KEYS[8], 'hash')
     or not check_type(KEYS[9], 'string') or not check_type(KEYS[10], 'string')
     or not check_type(KEYS[11], 'hash') or not check_type(KEYS[12], 'string')
     or not check_type(KEYS[13], 'hash') then
    return 'INVALID_KEY_TYPE'
  end

  local global_gate = redis.call('GET', KEYS[1])
  if global_gate ~= 'ready' then
    return 'RECOVERY_REQUIRED'
  end

  local global_gen = redis.call('GET', KEYS[2])
  if not global_gen then
    return 'RECOVERY_REQUIRED'
  end
  if global_gen ~= expected_global_gen then
    return 'FENCED'
  end

  local run_id = string.match(redis.call('INFO', 'server'), 'run_id:([a-zA-Z0-9]+)')
  local expected_run = string.match(expected_global_gen, '^([^|]+)|')
  if not run_id or run_id ~= expected_run then
    return 'RECOVERY_REQUIRED'
  end

  local org_gate = redis.call('GET', KEYS[4])
  if not org_gate or org_gate == 'needs_hydration' then
    return 'NEEDS_HYDRATION'
  end
  if org_gate ~= 'ready' then
    return 'RECOVERY_REQUIRED'
  end

  local org_gen = redis.call('GET', KEYS[3])
  if not org_gen then
    return 'NEEDS_HYDRATION'
  end
  if org_gen ~= expected_org_gen then
    return 'FENCED'
  end

  if not read_counter(KEYS[5]) or not read_counter(KEYS[9])
     or not read_counter(KEYS[10]) or not read_counter(KEYS[12]) then
    return 'RECOVERY_REQUIRED'
  end
  return 'OK'
end

local function attempt_amount(KEYS, attempt_id)
  return parse_nonneg_int(redis.call('HGET', KEYS[8], attempt_id))
end

local function generation_epoch(value)
  return string.match(value, '^[^|]+|([1-9]%d*)$')
end

local function reservation_owner(KEYS, attempt_id)
  local owner = redis.call('HGET', KEYS[13], attempt_id)
  if not owner then return nil, nil end
  local epoch, deadline = string.match(owner, '^([1-9]%d*):(%d+)$')
  return epoch, parse_nonneg_int(deadline)
end

local function source_bucket(state)
  if state == 'RESERVED_ACTIVE' then return 9 end
  if state == 'LEASE_EXPIRED_HOLD' then return 10 end
  if state == 'PENDING_SETTLE' then return 12 end
  return nil
end

local function redis_now_ms()
  local t = redis.call('TIME')
  return tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end
`;

const RESERVE_LUA = `
${LUA_PREFLIGHT_HELPERS}

local expected_global_gen = ARGV[1]
local expected_org_gen = ARGV[2]
local attempt_id = ARGV[3]
local estimated_cost = parse_nonneg_int(ARGV[4])
local monthly_budget = parse_nonneg_int(ARGV[5])
local lease_ttl_ms = parse_nonneg_int(ARGV[6])
local deadline_ms = parse_nonneg_int(ARGV[7])
local epoch = generation_epoch(expected_global_gen)

if not epoch or not deadline_ms or not attempt_id or attempt_id == '' or not estimated_cost or not monthly_budget or not lease_ttl_ms or lease_ttl_ms <= 0 then
  return {'INVALID_ARGS'}
end

local gate_status = preflight_keys_and_gates(KEYS, expected_global_gen, expected_org_gen)
if gate_status ~= 'OK' then
  return {gate_status}
end

local settled = read_counter(KEYS[5])
local res_total = read_counter(KEYS[9])
local expired_total = read_counter(KEYS[10])
local pending_total = read_counter(KEYS[12])
if not settled or not res_total or not expired_total or not pending_total then
  return {'INVALID_KEY_TYPE'}
end

local current_state = redis.call('HGET', KEYS[6], attempt_id)
if current_state and current_state ~= 'NONE' then
  return {'DUPLICATE', current_state}
end

local projected = settled + pending_total + res_total + expired_total + estimated_cost
if projected > MAX_MICRODOLLARS then
  return {'INVALID_ARGS'}
end
if projected > monthly_budget then
  return {'REJECTED_BUDGET'}
end

local now_ms = redis_now_ms()
if deadline_ms <= now_ms then return {'INVALID_ARGS'} end
local expires_at_ms = math.min(now_ms + lease_ttl_ms, deadline_ms)

redis.call('HSET', KEYS[13], attempt_id, epoch .. ':' .. ARGV[7])
redis.call('HSET', KEYS[6], attempt_id, 'RESERVED_ACTIVE')
redis.call('HSET', KEYS[8], attempt_id, ARGV[4])
redis.call('ZADD', KEYS[7], expires_at_ms, attempt_id)
redis.call('INCRBY', KEYS[9], estimated_cost)

return {'RESERVED', 'RESERVED_ACTIVE', tostring(expires_at_ms)}
`;

const RENEW_LEASE_LUA = `
${LUA_PREFLIGHT_HELPERS}

local expected_global_gen = ARGV[1]
local expected_org_gen = ARGV[2]
local attempt_id = ARGV[3]
local lease_ttl_ms = parse_nonneg_int(ARGV[4])

if not attempt_id or attempt_id == '' or not lease_ttl_ms or lease_ttl_ms <= 0 then
  return {'INVALID_ARGS'}
end

local gate_status = preflight_keys_and_gates(KEYS, expected_global_gen, expected_org_gen)
if gate_status ~= 'OK' then
  return {gate_status}
end

local current_state = redis.call('HGET', KEYS[6], attempt_id)
if not current_state or current_state == 'NONE' then
  return {'MISSING', 'NONE'}
end
if current_state == 'LEASE_EXPIRED_HOLD' then
  return {'EXPIRED', 'LEASE_EXPIRED_HOLD'}
end
if current_state ~= 'RESERVED_ACTIVE' then
  return {'NOOP', current_state}
end

local now_ms = redis_now_ms()
local score = tonumber(redis.call('ZSCORE', KEYS[7], attempt_id))
local amt = attempt_amount(KEYS, attempt_id)
local _, deadline_ms = reservation_owner(KEYS, attempt_id)
if not score or not amt or not deadline_ms or read_counter(KEYS[9]) < amt then
  return {'RECOVERY_REQUIRED'}
end
if score <= now_ms then
  if read_counter(KEYS[10]) + amt > MAX_MICRODOLLARS then
    return {'RECOVERY_REQUIRED'}
  end
  redis.call('HSET', KEYS[6], attempt_id, 'LEASE_EXPIRED_HOLD')
  redis.call('ZREM', KEYS[7], attempt_id)
  redis.call('DECRBY', KEYS[9], amt)
  redis.call('INCRBY', KEYS[10], amt)
  return {'EXPIRED', 'LEASE_EXPIRED_HOLD'}
end

local expires_at_ms = math.min(now_ms + lease_ttl_ms, deadline_ms)
redis.call('ZADD', KEYS[7], expires_at_ms, attempt_id)
return {'RENEWED', 'RESERVED_ACTIVE', tostring(expires_at_ms)}
`;

const EXPIRE_LEASE_LUA = `
${LUA_PREFLIGHT_HELPERS}

local expected_global_gen = ARGV[1]
local expected_org_gen = ARGV[2]
local max_batch = parse_nonneg_int(ARGV[3])

if not max_batch or max_batch <= 0 or max_batch > 100 then
  return {'INVALID_ARGS'}
end

local gate_status = preflight_keys_and_gates(KEYS, expected_global_gen, expected_org_gen)
if gate_status ~= 'OK' then
  return {gate_status}
end

local now_ms = redis_now_ms()
local expired_ids = redis.call('ZRANGEBYSCORE', KEYS[7], '-inf', now_ms, 'LIMIT', 0, max_batch)
local to_expire = {}
local amount_to_move = 0

for _, attempt_id in ipairs(expired_ids) do
  local current_state = redis.call('HGET', KEYS[6], attempt_id)
  if current_state == 'RESERVED_ACTIVE' then
    local amt = attempt_amount(KEYS, attempt_id)
    if not amt or amt > MAX_MICRODOLLARS - amount_to_move then
      return {'RECOVERY_REQUIRED'}
    end
    amount_to_move = amount_to_move + amt
    table.insert(to_expire, attempt_id)
  end
end

if amount_to_move > read_counter(KEYS[9])
   or read_counter(KEYS[10]) + amount_to_move > MAX_MICRODOLLARS then
  return {'RECOVERY_REQUIRED'}
end

for _, attempt_id in ipairs(to_expire) do
  redis.call('ZREM', KEYS[7], attempt_id)
  redis.call('HSET', KEYS[6], attempt_id, 'LEASE_EXPIRED_HOLD')
end
if #to_expire > 0 then
  redis.call('DECRBY', KEYS[9], amount_to_move)
  redis.call('INCRBY', KEYS[10], amount_to_move)
end

return {'OK', tostring(#to_expire)}
`;

const COMPLETE_STREAM_LUA = `
${LUA_PREFLIGHT_HELPERS}

local expected_global_gen = ARGV[1]
local expected_org_gen = ARGV[2]
local attempt_id = ARGV[3]
local effective_cost = parse_nonneg_int(ARGV[4])
local metadata_json = ARGV[5]

if not attempt_id or attempt_id == '' or not effective_cost or not metadata_json or metadata_json == '' then
  return {'INVALID_ARGS'}
end

local gate_status = preflight_keys_and_gates(KEYS, expected_global_gen, expected_org_gen)
if gate_status ~= 'OK' then
  return {gate_status}
end

local current_state = redis.call('HGET', KEYS[6], attempt_id)
if not current_state or current_state == 'NONE' then
  return {'RECOVERY_REQUIRED', 'NONE'}
end
if current_state == 'PENDING_SETTLE' or current_state == 'ACKED' then
  return {'NOOP', current_state}
end
if current_state == 'CANCELLED' then
  return {'INVARIANT_VIOLATION', 'CANCELLED'}
end

local metadata = cjson.decode(metadata_json)
metadata.completedAtMs = redis_now_ms()
metadata_json = cjson.encode(metadata)

local index = source_bucket(current_state)
if not index then
  return {'INVARIANT_VIOLATION', current_state}
end
local amt = attempt_amount(KEYS, attempt_id)
if not amt or read_counter(KEYS[index]) < amt
   or read_counter(KEYS[12]) + effective_cost > MAX_MICRODOLLARS then
  return {'RECOVERY_REQUIRED'}
end

if current_state == 'RESERVED_ACTIVE' then
  redis.call('ZREM', KEYS[7], attempt_id)
end
redis.call('DECRBY', KEYS[index], amt)

redis.call('HDEL', KEYS[13], attempt_id)
redis.call('HSET', KEYS[6], attempt_id, 'PENDING_SETTLE')
redis.call('HSET', KEYS[8], attempt_id, ARGV[4])
redis.call('HSET', KEYS[11], attempt_id, metadata_json)
redis.call('INCRBY', KEYS[12], effective_cost)

return {'PENDING_SETTLE', 'PENDING_SETTLE'}
`;

const ACK_LEDGER_LUA = `
${LUA_PREFLIGHT_HELPERS}

local expected_global_gen = ARGV[1]
local expected_org_gen = ARGV[2]
local attempt_id = ARGV[3]
local committed_cost = parse_nonneg_int(ARGV[4])

if not attempt_id or attempt_id == '' or not committed_cost then
  return {'INVALID_ARGS'}
end

local gate_status = preflight_keys_and_gates(KEYS, expected_global_gen, expected_org_gen)
if gate_status ~= 'OK' then
  return {gate_status}
end

local current_state = redis.call('HGET', KEYS[6], attempt_id)
if not current_state or current_state == 'NONE' then
  return {'RECOVERY_REQUIRED', 'NONE'}
end
if current_state == 'ACKED' then
  return {'NOOP', 'ACKED'}
end
if current_state == 'CANCELLED' then
  return {'INVARIANT_VIOLATION', 'CANCELLED'}
end

local index = source_bucket(current_state)
if not index then
  return {'INVARIANT_VIOLATION', current_state}
end
local amt = attempt_amount(KEYS, attempt_id)
if not amt or read_counter(KEYS[index]) < amt
   or read_counter(KEYS[5]) + committed_cost > MAX_MICRODOLLARS then
  return {'RECOVERY_REQUIRED'}
end

if current_state == 'RESERVED_ACTIVE' then
  redis.call('ZREM', KEYS[7], attempt_id)
elseif current_state == 'PENDING_SETTLE' then
  redis.call('HDEL', KEYS[11], attempt_id)
end
redis.call('DECRBY', KEYS[index], amt)

redis.call('HDEL', KEYS[13], attempt_id)
redis.call('HDEL', KEYS[8], attempt_id)
redis.call('INCRBY', KEYS[5], committed_cost)
redis.call('HSET', KEYS[6], attempt_id, 'ACKED')

return {'ACKED', 'ACKED'}
`;

const CANCEL_RESERVATION_LUA = `
${LUA_PREFLIGHT_HELPERS}

local expected_global_gen = ARGV[1]
local expected_org_gen = ARGV[2]
local attempt_id = ARGV[3]
local proof_mode = ARGV[4]

if not attempt_id or attempt_id == '' or (proof_mode ~= 'ROLLBACK' and proof_mode ~= 'OLD_EPOCH_FENCED') then
  return {'INVALID_ARGS'}
end

local gate_status = preflight_keys_and_gates(KEYS, expected_global_gen, expected_org_gen)
if gate_status ~= 'OK' then
  return {gate_status}
end

local current_state = redis.call('HGET', KEYS[6], attempt_id)
if not current_state or current_state == 'NONE' or current_state == 'CANCELLED' then
  return {'NOOP', current_state or 'NONE'}
end
if current_state == 'PENDING_SETTLE' or current_state == 'ACKED' then
  return {'REJECTED', current_state}
end

local owner_epoch, deadline_ms = reservation_owner(KEYS, attempt_id)
local current_epoch = generation_epoch(expected_global_gen)
if not owner_epoch or not deadline_ms or not current_epoch then
  return {'RECOVERY_REQUIRED'}
end
if proof_mode == 'ROLLBACK' and owner_epoch ~= current_epoch then
  return {'REJECTED', current_state}
end
if proof_mode == 'OLD_EPOCH_FENCED' then
  local older = #owner_epoch < #current_epoch
     or (#owner_epoch == #current_epoch and owner_epoch < current_epoch)
  if owner_epoch ~= ARGV[5] or not older or redis_now_ms() < deadline_ms + 5000 then
    return {'REJECTED', current_state}
  end
end

local index = source_bucket(current_state)
if not index then
  return {'REJECTED', current_state}
end
local amt = attempt_amount(KEYS, attempt_id)
if not amt or read_counter(KEYS[index]) < amt then
  return {'RECOVERY_REQUIRED'}
end

if current_state == 'RESERVED_ACTIVE' then
  redis.call('ZREM', KEYS[7], attempt_id)
end
redis.call('DECRBY', KEYS[index], amt)

redis.call('HDEL', KEYS[13], attempt_id)
redis.call('HDEL', KEYS[8], attempt_id)
redis.call('HSET', KEYS[6], attempt_id, 'CANCELLED')

return {'CANCELLED', 'CANCELLED'}
`;

function buildKeys(ctx: AccountingContext): string[] {
  const ctrl = orgPeriodControlKeys(ctx.orgId, ctx.billingPeriod);
  const gen = orgPeriodGenerationKeys(ctx.orgId, ctx.billingPeriod, ctx.orgGeneration);
  return [
    GLOBAL_ADMISSION_GATE_KEY,
    GLOBAL_ADMISSION_GENERATION_KEY,
    ctrl.activeGeneration,
    ctrl.budgetGate,
    gen.settledSpend,
    gen.attemptState,
    gen.resExp,
    gen.resAmt,
    gen.resTotal,
    gen.expiredHoldTotal,
    gen.pendingSettle,
    gen.pendingTotal,
    gen.resOwner,
  ];
}

async function markOrgRecoveringBestEffort(redis: Redis, ctx: AccountingContext): Promise<void> {
  try {
    const ctrl = orgPeriodControlKeys(ctx.orgId, ctx.billingPeriod);
    await redis.eval(
      `if redis.call('GET', KEYS[1]) == ARGV[1] and redis.call('GET', KEYS[2]) == ARGV[2] then
         return redis.call('SET', KEYS[3], 'recovering')
       end`,
      3,
      GLOBAL_ADMISSION_GENERATION_KEY,
      ctrl.activeGeneration,
      ctrl.budgetGate,
      ctx.globalGeneration,
      ctx.orgGeneration,
    );
  } catch {
    // Best-effort only; caller still fails closed with RECOVERY_REQUIRED.
  }
}

async function evalAccountingScript(
  redis: Redis,
  ctx: AccountingContext,
  script: string,
  args: string[],
): Promise<string[]> {
  const keys = buildKeys(ctx);
  try {
    const raw = await redis.eval(script, keys.length, ...keys, ...args);
    if (!Array.isArray(raw) || typeof raw[0] !== 'string') {
      await markOrgRecoveringBestEffort(redis, ctx);
      throw new RedisGateError(
        'RECOVERY_REQUIRED',
        'Unexpected Redis Lua accounting response; marked organization recovering',
      );
    }
    return raw.map((item) => String(item));
  } catch (err: unknown) {
    if (err instanceof RedisGateError) {
      throw err;
    }
    await markOrgRecoveringBestEffort(redis, ctx);
    throw new RedisGateError(
      'RECOVERY_REQUIRED',
      'Redis accounting execution could not be verified',
    );
  }
}

function serializeAllowlistedMetadata(meta: AllowlistedCompletionMetadata): string {
  const payload: Record<string, string | number> = {
    outcome: meta.outcome,
    effectiveCost: serializeMicrodollars(meta.effectiveCost),
  };
  if (meta.ledgerOutcome !== undefined) payload.ledgerOutcome = meta.ledgerOutcome;
  if (meta.actualCost !== undefined) payload.actualCost = serializeMicrodollars(meta.actualCost);
  if (meta.durationMs !== undefined) payload.durationMs = meta.durationMs;
  if (meta.httpStatus !== undefined) payload.httpStatus = meta.httpStatus;
  if (meta.model !== undefined) payload.model = meta.model;
  if (meta.provider !== undefined) payload.provider = meta.provider;
  if (meta.inputTokens !== undefined) payload.inputTokens = meta.inputTokens;
  if (meta.outputTokens !== undefined) payload.outputTokens = meta.outputTokens;
  return JSON.stringify(payload);
}

export async function reserveBudget(
  redis: Redis,
  ctx: AccountingContext,
  params: {
    attemptId: string;
    estimatedCost: Microdollars;
    monthlyBudget: Microdollars;
    leaseTtlMs: number;
    hardDeadlineMs: number;
  },
): Promise<ReserveResult> {
  const res = await evalAccountingScript(redis, ctx, RESERVE_LUA, [
    ctx.globalGeneration,
    ctx.orgGeneration,
    params.attemptId,
    serializeMicrodollars(params.estimatedCost),
    serializeMicrodollars(params.monthlyBudget),
    String(params.leaseTtlMs),
    String(params.hardDeadlineMs),
  ]);
  const status = res[0] as ReserveStatus;
  return {
    status,
    ...(res[1] ? { attemptState: res[1] as RedisAttemptState } : {}),
    ...(res[2] ? { expiresAtMs: Number(res[2]) } : {}),
  };
}

export async function renewLease(
  redis: Redis,
  ctx: AccountingContext,
  params: {
    attemptId: string;
    leaseTtlMs: number;
  },
): Promise<RenewLeaseResult> {
  const res = await evalAccountingScript(redis, ctx, RENEW_LEASE_LUA, [
    ctx.globalGeneration,
    ctx.orgGeneration,
    params.attemptId,
    String(params.leaseTtlMs),
  ]);
  const status = res[0] as RenewLeaseStatus;
  return {
    status,
    ...(res[1] ? { attemptState: res[1] as RedisAttemptState } : {}),
    ...(res[2] ? { expiresAtMs: Number(res[2]) } : {}),
  };
}

export async function expireLeases(
  redis: Redis,
  ctx: AccountingContext,
  maxBatch = 100,
): Promise<ExpireLeaseResult> {
  const res = await evalAccountingScript(redis, ctx, EXPIRE_LEASE_LUA, [
    ctx.globalGeneration,
    ctx.orgGeneration,
    String(maxBatch),
  ]);
  const status = res[0] as ExpireLeaseStatus;
  return {
    status,
    expiredCount: res[1] ? Number(res[1]) : 0,
  };
}

export async function completeStream(
  redis: Redis,
  ctx: AccountingContext,
  params: {
    attemptId: string;
    metadata: AllowlistedCompletionMetadata;
  },
): Promise<CompleteStreamResult> {
  const res = await evalAccountingScript(redis, ctx, COMPLETE_STREAM_LUA, [
    ctx.globalGeneration,
    ctx.orgGeneration,
    params.attemptId,
    serializeMicrodollars(params.metadata.effectiveCost),
    serializeAllowlistedMetadata(params.metadata),
  ]);
  const status = res[0] as CompleteStreamStatus;
  return {
    status,
    ...(res[1] ? { attemptState: res[1] as RedisAttemptState } : {}),
  };
}

export async function ackLedger(
  redis: Redis,
  ctx: AccountingContext,
  params: {
    attemptId: string;
    committedCost: Microdollars;
  },
): Promise<AckLedgerResult> {
  const res = await evalAccountingScript(redis, ctx, ACK_LEDGER_LUA, [
    ctx.globalGeneration,
    ctx.orgGeneration,
    params.attemptId,
    serializeMicrodollars(params.committedCost),
  ]);
  const status = res[0] as AckLedgerStatus;
  return {
    status,
    ...(res[1] ? { attemptState: res[1] as RedisAttemptState } : {}),
  };
}

export async function cancelReservation(
  redis: Redis,
  ctx: AccountingContext,
  params: {
    attemptId: string;
    proof: CancelProof;
  },
): Promise<CancelReservationResult> {
  if (params.proof.mode === 'ROLLBACK') {
    if (!params.proof.pgAdmissionRolledBack) {
      throw new RedisGateError(
        'RECOVERY_REQUIRED',
        'Cancellation rejected: PostgreSQL admission rollback is not confirmed',
      );
    }
  } else if (params.proof.mode === 'OLD_EPOCH_FENCED') {
    if (
      !params.proof.oldEpochFenced ||
      !params.proof.oldProcessConfirmedStopped ||
      !params.proof.deadlineAndGraceElapsed ||
      !params.proof.pgAttemptRowVerifiedAbsent
    ) {
      throw new RedisGateError(
        'RECOVERY_REQUIRED',
        'Cancellation rejected: old-epoch fencing proof conditions are incomplete',
      );
    }
  } else {
    throw new RedisGateError('RECOVERY_REQUIRED', 'Invalid cancellation proof mode');
  }

  const res = await evalAccountingScript(redis, ctx, CANCEL_RESERVATION_LUA, [
    ctx.globalGeneration,
    ctx.orgGeneration,
    params.attemptId,
    params.proof.mode,
    params.proof.mode === 'OLD_EPOCH_FENCED' ? params.proof.reservationEpoch.toString() : '',
  ]);
  const status = res[0] as CancelReservationStatus;
  return {
    status,
    ...(res[1] ? { attemptState: res[1] as RedisAttemptState } : {}),
  };
}
