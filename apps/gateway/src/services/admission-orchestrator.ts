import { ProviderCircuitBreaker, isRetryableAttempt } from '../providers/circuit-breaker.js';
import { resolveProviderAndModel, validateProviderCapabilities } from '../providers/registry.js';
import crypto from 'node:crypto';
import type pg from 'pg';
import type { Redis } from 'ioredis';
import { persistDirectDurableCompletion } from '../recovery/global-rebuild.js';
import type { GatewayRecovery } from '../recovery/gateway-recovery.js';
import { RedisGateError } from '../redis/keys.js';
import {
  enqueueAttemptPersistence,
  type createAttemptPersistenceQueue,
} from '../worker/persistence-worker.js';
import {
  calculateTokenCostMicrodollars,
  MOCK_DETERMINISTIC_MODEL,
  MOCK_FALLBACK_MODEL,
  type ModelPricingEntry,
} from '@switchyard/shared';
import type { VirtualKeyPolicy, VirtualKeyPrincipal } from '../auth/authorization.js';
import {
  assertPreDispatchEligible,
  type HeartbeatFencingManager,
} from '../lifecycle/heartbeat-fencing.js';
import {
  ConcurrencyLimiter,
  isModelAllowed,
  type ConcurrencyLease,
  type ConcurrencyLimits,
} from '../policies/concurrency.js';
import { RedisTokenBucketLimiter } from '../policies/rate-limits.js';
import { verifyGlobalAdmissionState } from '../redis/safety.js';
import { hydrateOrgPeriod } from '../redis/hydration.js';
import { orgPeriodControlKeys } from '../redis/keys.js';
import {
  EpochMismatchError,
  EpochVerificationError,
  VirtualKeyNotFoundError,
  VirtualKeyRevokedError,
  verifyAdmissionFencing,
} from '../db/admission-fencing.js';
import {
  admitLogicalRequest,
  finalizeLogicalRequest,
  type LogicalRequestRecord,
  type TerminalLogicalRequestStatus,
} from '../db/logical-requests.js';
import { TenantTransactionError, withTenant } from '../db/tenant.js';
import {
  cancelReservation,
  completeStream,
  reserveBudget,
  renewLease,
  type AccountingContext,
  type AttemptOutcome as LuaAttemptOutcome,
} from '../lua/accounting.js';
import { PolicyError } from '../policies/ip-throttle.js';
import {
  validateDispatchRequest,
  type RequestValidationPolicy,
} from '../policies/request-validation.js';
import { PayloadCapture, redactRequest } from '../privacy/payload-policy.js';
import type {
  AttemptFinalizationOwnership,
  AttemptFinalizer,
  AttemptOutcome,
  NormalizedAttemptResult,
  SyntheticDispatcher,
} from '../providers/contracts.js';

const MOCK_PROVIDER = MOCK_DETERMINISTIC_MODEL.provider;

export interface AdmissionProcess {
  readonly gatewayInstanceId: string;
  readonly gatewayEpoch: bigint;
  readonly fencing: Pick<
    HeartbeatFencingManager,
    'isFenced' | 'getFencedReason' | 'registerActiveStream'
  >;
  readonly recovery?: GatewayRecovery;
  readonly persistenceQueue?: ReturnType<typeof createAttemptPersistenceQueue>;
  readonly provider?: string;
  readonly enabledProviders?: ReadonlySet<string> | readonly string[];
  readonly mockFallbackEnabled?: boolean;
  readonly fallbackModels?: Readonly<Record<string, string>>;
  readonly concurrencyLimits: Required<Omit<ConcurrencyLimits, 'virtualKey'>>;
}

export class AdmissionRejectedError extends Error {
  public readonly code: string;
  public readonly httpStatus: number;
  public readonly requestId: string | undefined;
  public readonly attemptId: string | undefined;

  constructor(params: {
    code: string;
    message: string;
    httpStatus: number;
    requestId?: string;
    attemptId?: string;
  }) {
    super(params.message);
    this.name = 'AdmissionRejectedError';
    this.code = params.code;
    this.httpStatus = params.httpStatus;
    this.requestId = params.requestId;
    this.attemptId = params.attemptId;
  }
}

export class AmbiguousAdmissionCommitError extends Error {
  public readonly requestId: string;
  public readonly attemptId: string;
  public readonly billingPeriod: string;

  constructor(requestId: string, attemptId: string, billingPeriod: string, cause: unknown) {
    super(
      `Ambiguous PostgreSQL commit for attempt ${attemptId} (request ${requestId}); Redis hold preserved`,
      { cause },
    );
    this.name = 'AmbiguousAdmissionCommitError';
    this.requestId = requestId;
    this.attemptId = attemptId;
    this.billingPeriod = billingPeriod;
  }
}

export interface AdmitAndDispatchInput {
  readonly requestId?: string;
  readonly principal: VirtualKeyPrincipal & { readonly keyPolicy: VirtualKeyPolicy };
  readonly rawBody: unknown;
  readonly rawBodyBytes: number;
  readonly validationPolicy?: RequestValidationPolicy;
  readonly leaseTtlMs: number;
  readonly deadlineAt: Date;
  readonly hardDeadlineAt: Date;
  readonly signal?: AbortSignal;
}

export interface AdmitAndDispatchResult {
  readonly requestId: string;
  readonly attemptId: string;
  readonly billingPeriod: string;
  readonly logicalRequest: LogicalRequestRecord;
  readonly attemptResult: NormalizedAttemptResult;
}

export class GatewayAttemptFinalizer implements AttemptFinalizer {
  private readonly pool: pg.Pool;
  private readonly redis: Redis;
  private readonly accountingContext: Pick<AccountingContext, 'orgGeneration' | 'globalGeneration'>;

  constructor(
    pool: pg.Pool,
    redis: Redis,
    accountingContext: Pick<AccountingContext, 'orgGeneration' | 'globalGeneration'>,
    private readonly persistenceQueue?: ReturnType<typeof createAttemptPersistenceQueue>,
    private readonly recovery?: GatewayRecovery,
  ) {
    this.pool = pool;
    this.redis = redis;
    this.accountingContext = accountingContext;
  }

  async finalizeAttempt(
    ownership: AttemptFinalizationOwnership,
    result: NormalizedAttemptResult,
  ): Promise<void> {
    const attempt = await withTenant(this.pool, ownership.orgId, async (client) => {
      const { rows } = await client.query<{
        billing_period: string;
        request_id: string;
        provider: string;
        model: string;
        estimated_cost_microdollars: string;
      }>(
        `SELECT billing_period, request_id, provider, model, estimated_cost_microdollars::text
           FROM public.provider_attempts
          WHERE attempt_id = $1 AND org_id = $2 AND gateway_instance_id = $3 AND gateway_epoch = $4
            AND status = 'reserved'`,
        [
          ownership.attemptId,
          ownership.orgId,
          ownership.gatewayInstanceId,
          ownership.gatewayEpoch.toString(),
        ],
      );
      return rows[0];
    });
    if (!attempt) return;

    const actualCost = result.outcome === 'interrupted' ? null : result.actualCostMicrodollars;
    const effectiveCost = actualCost ?? BigInt(attempt.estimated_cost_microdollars);
    const completed = await completeStream(
      this.redis,
      {
        orgId: ownership.orgId,
        billingPeriod: attempt.billing_period,
        ...this.accountingContext,
      },
      {
        attemptId: ownership.attemptId,
        metadata: {
          outcome: mapAttemptOutcomeToLua(result.outcome),
          ledgerOutcome: result.outcome,
          effectiveCost,
          ...(actualCost === null ? {} : { actualCost }),
          durationMs: result.durationMs,
          ...(result.httpStatus === null ? {} : { httpStatus: result.httpStatus }),
          model: attempt.model,
          provider: attempt.provider,
          ...(result.tokensIn !== null ? { inputTokens: result.tokensIn } : {}),
          ...(result.tokensOut !== null ? { outputTokens: result.tokensOut } : {}),
        },
      },
    ).catch(() => null);
    if (completed?.status !== 'PENDING_SETTLE' && completed?.status !== 'NOOP') {
      this.recovery?.requestRecovery();
      await persistDirectDurableCompletion({
        pool: this.pool,
        orgId: ownership.orgId,
        billingPeriod: attempt.billing_period,
        attemptId: ownership.attemptId,
        status: result.outcome === 'interrupted' ? 'interrupted' : 'settled',
        outcome: result.outcome,
        actualCostMicrodollars: actualCost,
        ...(result.tokensIn === null ? {} : { tokensIn: result.tokensIn }),
        ...(result.tokensOut === null ? {} : { tokensOut: result.tokensOut }),
        ...(result.httpStatus === null ? {} : { httpStatus: result.httpStatus }),
        durationMs: result.durationMs,
      });
      return;
    }
    if (completed.status === 'PENDING_SETTLE' && this.persistenceQueue) {
      // If enqueue fails, the pending Redis completion remains available to maintenance.
      await enqueueAttemptPersistence(this.persistenceQueue, {
        attemptId: ownership.attemptId,
        requestId: attempt.request_id,
        orgId: ownership.orgId,
        billingPeriod: attempt.billing_period,
        outcome: result.outcome,
        tokensIn: result.tokensIn,
        tokensOut: result.tokensOut,
        durationMs: result.durationMs,
        httpStatus: result.httpStatus,
        actualCostMicrodollars: actualCost?.toString() ?? null,
        costStatus: actualCost === null ? 'estimated' : 'confirmed',
      });
    }
  }
}

export class AdmissionOrchestrator {
  private readonly pool: pg.Pool;
  private readonly redis: Redis;
  private readonly dispatcher: SyntheticDispatcher;
  private readonly breaker: ProviderCircuitBreaker;
  private readonly concurrency: ConcurrencyLimiter;
  private readonly rateLimits: RedisTokenBucketLimiter;

  constructor(
    pool: pg.Pool,
    redis: Redis,
    dispatcher: SyntheticDispatcher,
    private readonly processState: AdmissionProcess,
  ) {
    this.pool = pool;
    this.redis = redis;
    this.dispatcher = dispatcher;
    this.breaker = new ProviderCircuitBreaker(redis);
    this.concurrency = new ConcurrencyLimiter(redis);
    this.rateLimits = new RedisTokenBucketLimiter(redis);
  }

  async admitAndDispatch(
    input: AdmitAndDispatchInput,
    dispatcher: SyntheticDispatcher = this.dispatcher,
  ): Promise<AdmitAndDispatchResult> {
    return this.processState.recovery
      ? this.processState.recovery.track(
          (signal) => this.dispatch({ ...input, signal }, dispatcher),
          input.signal,
        )
      : this.dispatch(input, dispatcher);
  }

  private async dispatch(
    input: AdmitAndDispatchInput,
    dispatcher: SyntheticDispatcher,
  ): Promise<AdmitAndDispatchResult> {
    const { principal } = input;
    const { orgId, keyId: virtualKeyId, keyPolicy } = principal;
    const { gatewayEpoch, gatewayInstanceId, fencing } = this.processState;
    if (principal.type !== 'virtual_key') {
      throw new PolicyError({
        code: 'INVALID_REQUEST',
        message: 'Virtual key required',
        httpStatus: 401,
        retryable: false,
      });
    }
    const validated = validateDispatchRequest(
      input.rawBody,
      input.rawBodyBytes,
      input.validationPolicy,
    );
    const enabledProviders = this.processState.enabledProviders
      ? new Set(this.processState.enabledProviders)
      : undefined;
    const primaryPricing = resolveProviderAndModel(validated.model, {
      ...(this.processState.provider ? { preferredProvider: this.processState.provider } : {}),
      ...(enabledProviders ? { enabledProviders } : {}),
    });
    const primaryProvider = primaryPricing.provider;
    const primaryModel = primaryPricing.modelId;
    if (
      !isModelAllowed(primaryProvider, primaryModel, {
        allowedModels: keyPolicy.allowedModels,
        requireAllowlist: true,
      })
    ) {
      throw new PolicyError({
        code: 'MODEL_NOT_SUPPORTED',
        message: 'Model is not authorized',
        httpStatus: 400,
        retryable: false,
      });
    }
    const normalizedValidated =
      validated.model === primaryModel ? validated : { ...validated, model: primaryModel };
    const outputTokens =
      normalizedValidated.max_tokens ?? Math.min(4096, primaryPricing.maxOutputTokens);
    const inputTokens = normalizedValidated.messages.reduce(
      (total, message) =>
        total + 4 + Buffer.byteLength(message.content) + Buffer.byteLength(message.name ?? ''),
      2,
    );
    validateProviderCapabilities(primaryPricing, normalizedValidated, inputTokens, outputTokens);

    const redact =
      keyPolicy.piiRedactionEnabled ||
      normalizedValidated.pii_redaction === true ||
      input.validationPolicy?.requirePiiRedaction === true;
    const prepared = redact
      ? redactRequest(normalizedValidated)
      : { request: normalizedValidated, count: 0 };

    const deadlineMs = Math.min(input.deadlineAt.getTime(), input.hardDeadlineAt.getTime());
    if (!Number.isSafeInteger(deadlineMs) || deadlineMs > Date.now() + 300_000) {
      throw new PolicyError({
        code: 'INVALID_REQUEST',
        message: 'Invalid synthetic dispatch deadline',
        httpStatus: 400,
        retryable: false,
      });
    }
    const hardDeadlineAt = new Date(deadlineMs);
    assertPreDispatchEligible({ fencing, hardDeadlineAt });
    input.signal?.throwIfAborted();

    const { generation } = await verifyGlobalAdmissionState(this.redis, gatewayEpoch);

    const requestId = input.requestId ?? crypto.randomUUID();
    const primaryId = crypto.randomUUID();
    const estimatedCostMicrodollars =
      calculateTokenCostMicrodollars(
        BigInt(inputTokens),
        primaryPricing.inputMicrodollarsPerMillion,
      ) +
      calculateTokenCostMicrodollars(
        BigInt(outputTokens),
        primaryPricing.outputMicrodollarsPerMillion,
      );
    const monthlyBudgetMicrodollars = await withTenant(this.pool, orgId, async (client) => {
      const result = await client.query<{ budget: string }>(
        'SELECT monthly_budget_microdollars::text AS budget FROM public.organizations WHERE id = $1',
        [orgId],
      );
      return BigInt(result.rows[0]!.budget);
    });
    const primaryPermit = await this.breaker.acquire(orgId, primaryProvider);
    const requestLease = await this.concurrency.assertAcquire(
      {
        global: this.processState.concurrencyLimits.global,
        org: this.processState.concurrencyLimits.org,
        virtualKey: keyPolicy.concurrentStreamLimit,
      },
      { orgId, virtualKeyId },
    );
    let primaryProviderLease: ConcurrencyLease | undefined;
    const releasePrimaryProviderLease = async () => {
      if (!primaryProviderLease) return;
      const toRelease = primaryProviderLease;
      primaryProviderLease = undefined;
      await this.concurrency.release(toRelease).catch(() => {});
    };
    try {
      primaryProviderLease = await this.concurrency.assertAcquire(
        { provider: this.processState.concurrencyLimits.provider },
        { provider: primaryProvider },
      );
      const tpm = { capacity: keyPolicy.tpmLimit, refillPerMinute: keyPolicy.tpmLimit };
      await this.rateLimits.assertRpmAllowed(virtualKeyId, {
        capacity: keyPolicy.rpmLimit,
        refillPerMinute: keyPolicy.rpmLimit,
      });
      await this.rateLimits.assertTpmAllowed(virtualKeyId, tpm, inputTokens + outputTokens, {
        attemptId: primaryId,
        refundableTokens: outputTokens,
      });
      // SW-2.6.1: Persist durable logical request row (sets immutable UTC billing_period)
      const logicalRequest = await admitLogicalRequest(this.pool, {
        requestId,
        orgId,
        virtualKeyId,
        gatewayInstanceId,
        gatewayEpoch,
        requestedModel: primaryModel,
        piiRedactedCount: prepared.count,
        deadlineAt: input.deadlineAt,
      });

      const control = orgPeriodControlKeys(orgId, logicalRequest.billingPeriod);
      const [activeGeneration, budgetGate] = await this.redis.mget(
        control.activeGeneration,
        control.budgetGate,
      );
      const orgGeneration =
        activeGeneration && budgetGate === 'ready'
          ? activeGeneration
          : (
              await hydrateOrgPeriod({
                pool: this.pool,
                redis: this.redis,
                orgId,
                billingPeriod: logicalRequest.billingPeriod,
                expectedGlobalGeneration: generation,
              })
            ).generation;
      const accountingCtx: AccountingContext = {
        orgId,
        billingPeriod: logicalRequest.billingPeriod,
        orgGeneration,
        globalGeneration: generation,
      };

      const dispatchAttempt = async (
        attemptId: string,
        attemptNumber: number,
        attemptProvider: string,
        attemptModel: string,
        estimate: bigint,
        permit: typeof primaryPermit,
        previousAttempt?: { provider: string; model: string },
      ) => {
        const payload = { ...prepared.request, model: attemptModel };
        // SW-2.6.2 step 3: Redis RESERVE
        const reserveRes = await reserveBudget(this.redis, accountingCtx, {
          attemptId,
          estimatedCost: estimate,
          monthlyBudget: monthlyBudgetMicrodollars,
          leaseTtlMs: input.leaseTtlMs,
          hardDeadlineMs: deadlineMs,
        });

        if (reserveRes.status !== 'RESERVED') {
          if (['RECOVERY_REQUIRED', 'INVALID_KEY_TYPE', 'FENCED'].includes(reserveRes.status)) {
            this.processState.recovery?.requestRecovery();
          }
          await finalizeLogicalRequest(this.pool, {
            requestId,
            orgId,
            status: 'failed',
            attemptCount: attemptNumber - 1,
            ...(previousAttempt
              ? { finalProvider: previousAttempt.provider, finalModel: previousAttempt.model }
              : {}),
            httpStatus: reserveRes.status === 'REJECTED_BUDGET' ? 402 : 503,
            errorCode:
              reserveRes.status === 'REJECTED_BUDGET'
                ? 'BUDGET_EXCEEDED'
                : `RESERVE_${reserveRes.status}`,
          });
          throw new AdmissionRejectedError({
            code:
              reserveRes.status === 'REJECTED_BUDGET'
                ? 'BUDGET_EXCEEDED'
                : `RESERVE_${reserveRes.status}`,
            message: `Redis budget reservation failed with status ${reserveRes.status}`,
            httpStatus: reserveRes.status === 'REJECTED_BUDGET' ? 402 : 503,
            requestId,
            attemptId,
          });
        }

        // SW-2.6.2 step 4: PG attempt-admission transaction
        try {
          await withTenant(this.pool, orgId, async (client) => {
            await verifyAdmissionFencing(client, {
              expectedEpoch: gatewayEpoch,
              orgId,
              virtualKeyId,
            });

            await client.query(
              `INSERT INTO public.provider_attempts (
               attempt_id,
               request_id,
               org_id,
               virtual_key_id,
               attempt_number,
               gateway_instance_id,
               gateway_epoch,
               billing_period,
               provider,
               model,
               status,
               cost_status,
               estimated_cost_microdollars,
               hard_deadline_at
             ) VALUES (
               $1, $2, $3, $4, $12, $5, $6, $7, $8, $9, 'reserved', 'estimated', $10, $11
             )`,
              [
                attemptId,
                requestId,
                orgId,
                virtualKeyId,
                gatewayInstanceId,
                gatewayEpoch.toString(10),
                logicalRequest.billingPeriod,
                attemptProvider,
                attemptModel,
                estimate.toString(10),
                hardDeadlineAt,
                attemptNumber,
              ],
            );
          });
        } catch (err) {
          if (isAmbiguousCommitError(err)) {
            // Ambiguous commit: preserve Redis hold and do NOT dispatch.
            throw new AmbiguousAdmissionCommitError(
              requestId,
              attemptId,
              logicalRequest.billingPeriod,
              err,
            );
          }

          // Conclusive PG rollback: narrow cancel in Redis and finalize logical request.
          await cancelReservation(this.redis, accountingCtx, {
            attemptId,
            proof: {
              mode: 'ROLLBACK',
              pgAdmissionRolledBack: true,
            },
          });

          const { code, httpStatus } = classifyPgAdmissionError(err);
          await finalizeLogicalRequest(this.pool, {
            requestId,
            orgId,
            status: 'failed',
            attemptCount: attemptNumber - 1,
            ...(previousAttempt
              ? { finalProvider: previousAttempt.provider, finalModel: previousAttempt.model }
              : {}),
            httpStatus,
            errorCode: code,
          });

          throw new AdmissionRejectedError({
            code,
            message: 'PostgreSQL attempt admission failed',
            httpStatus,
            requestId,
            attemptId,
          });
        }

        const finalizer = new GatewayAttemptFinalizer(
          this.pool,
          this.redis,
          { orgGeneration, globalGeneration: generation },
          this.processState.persistenceQueue,
          this.processState.recovery,
        );
        const ownership: AttemptFinalizationOwnership = {
          attemptId,
          orgId,
          owner: 'gateway_runtime',
          gatewayInstanceId,
          gatewayEpoch,
        };

        let capture: PayloadCapture | undefined;
        // SW-2.6.2 step 5: Final dispatch eligibility / deadline checks
        let attemptResult: NormalizedAttemptResult;
        const controller = new AbortController();
        const unregister = fencing.registerActiveStream(controller);
        const signal = AbortSignal.any([
          controller.signal,
          AbortSignal.timeout(Math.max(0, deadlineMs - Date.now())),
          ...(input.signal ? [input.signal] : []),
        ]);
        try {
          await withTenant(this.pool, orgId, async (client) => {
            const epoch = await client.query<{ gateway_epoch: string }>(
              'SELECT gateway_epoch::text FROM public.gateway_control WHERE id = 1',
            );
            if (epoch.rows[0]?.gateway_epoch !== gatewayEpoch.toString()) {
              throw new Error('Gateway epoch changed');
            }
          });
          const state = await verifyGlobalAdmissionState(this.redis, gatewayEpoch);
          if (state.generation !== accountingCtx.globalGeneration)
            throw new Error('Redis generation changed');
          const eligible = await renewLease(this.redis, accountingCtx, {
            attemptId,
            leaseTtlMs: input.leaseTtlMs,
          });
          if (eligible.status !== 'RENEWED') throw new Error('Attempt is no longer eligible');
          assertPreDispatchEligible({ fencing, hardDeadlineAt });
          signal.throwIfAborted();
          try {
            if (keyPolicy.storePayloads) capture = new PayloadCapture(payload);
            attemptResult = await dispatcher.dispatch({
              requestId,
              attemptId,
              orgId,
              provider: attemptProvider,
              model: attemptModel,
              hardDeadlineAt,
              payload,
              ...(capture ? { captureResponseText: (text: string) => capture?.append(text) } : {}),
              signal,
            });
          } catch {
            attemptResult = {
              outcome: 'interrupted',
              httpStatus: null,
              tokensIn: null,
              tokensOut: null,
              durationMs: 0,
              actualCostMicrodollars: null,
              errorCode: 'SYNTHETIC_DISPATCH_INTERRUPTED',
            };
          }
        } catch (error) {
          if (error instanceof RedisGateError) this.processState.recovery?.requestRecovery();
          const abortName = signal.reason instanceof Error ? signal.reason.name : undefined;
          const timedOut = abortName === 'TimeoutError';
          const disconnected = input.signal?.aborted && abortName === 'AbortError';
          attemptResult = {
            outcome: timedOut
              ? 'pre_token_timeout'
              : disconnected
                ? 'client_aborted'
                : signal.aborted
                  ? 'interrupted'
                  : 'pre_token_error',
            httpStatus: timedOut ? 504 : disconnected ? 499 : 503,
            tokensIn: 0,
            tokensOut: 0,
            durationMs: 0,
            actualCostMicrodollars: 0n,
            errorCode: 'PRE_DISPATCH_GUARD',
          };
        } finally {
          unregister();
        }
        if (isRetryableAttempt(attemptResult)) controller.abort();
        // Preserve completion until the ledger worker settles it.
        await finalizer.finalizeAttempt(ownership, attemptResult);
        await permit(attemptResult).catch(() => {});

        if (attemptResult.actualCostMicrodollars !== null && attemptResult.tokensOut !== null) {
          await this.rateLimits.refundTpm(
            virtualKeyId,
            attemptId,
            Math.max(0, outputTokens - attemptResult.tokensOut),
            tpm,
          );
        }
        return {
          attemptId,
          attemptNumber,
          provider: attemptProvider,
          model: attemptModel,
          attemptResult,
          capture,
        };
      };

      let last = await dispatchAttempt(
        primaryId,
        1,
        primaryProvider,
        primaryModel,
        estimatedCostMicrodollars,
        primaryPermit,
      );
      await releasePrimaryProviderLease();

      const fallbackTarget = resolveFallbackTarget(primaryPricing, this.processState);
      if (
        fallbackTarget &&
        isRetryableAttempt(last.attemptResult) &&
        !input.signal?.aborted &&
        Date.now() < deadlineMs
      ) {
        let fallbackPricing: ModelPricingEntry | undefined;
        try {
          const candidate = resolveProviderAndModel(fallbackTarget, {
            ...(enabledProviders ? { enabledProviders } : {}),
          });
          if (
            isModelAllowed(candidate.provider, candidate.modelId, {
              allowedModels: keyPolicy.allowedModels,
              requireAllowlist: true,
            })
          ) {
            validateProviderCapabilities(
              candidate,
              { ...normalizedValidated, model: candidate.modelId },
              inputTokens,
              outputTokens,
            );
            fallbackPricing = candidate;
          }
        } catch {
          fallbackPricing = undefined;
        }

        if (fallbackPricing) {
          const fallbackId = crypto.randomUUID();
          let fallbackPermit: typeof primaryPermit | undefined;
          let fallbackProviderLease: ConcurrencyLease | undefined;
          try {
            fallbackPermit = await this.breaker.acquire(orgId, fallbackPricing.provider);
            fallbackProviderLease = await this.concurrency.assertAcquire(
              { provider: this.processState.concurrencyLimits.provider },
              { provider: fallbackPricing.provider },
            );
            await this.rateLimits.assertTpmAllowed(virtualKeyId, tpm, inputTokens + outputTokens, {
              attemptId: fallbackId,
              refundableTokens: outputTokens,
            });
          } catch {
            if (fallbackProviderLease) {
              await this.concurrency.release(fallbackProviderLease).catch(() => {});
              fallbackProviderLease = undefined;
            }
            fallbackPermit = undefined;
          }
          if (fallbackPermit && fallbackProviderLease) {
            try {
              const fallbackEstimate =
                calculateTokenCostMicrodollars(
                  BigInt(inputTokens),
                  fallbackPricing.inputMicrodollarsPerMillion,
                ) +
                calculateTokenCostMicrodollars(
                  BigInt(outputTokens),
                  fallbackPricing.outputMicrodollarsPerMillion,
                );
              last = await dispatchAttempt(
                fallbackId,
                2,
                fallbackPricing.provider,
                fallbackPricing.modelId,
                fallbackEstimate,
                fallbackPermit,
                { provider: last.provider, model: last.model },
              );
            } finally {
              await this.concurrency.release(fallbackProviderLease).catch(() => {});
            }
          }
        }
      }
      const {
        attemptId,
        attemptNumber,
        provider: finalProvider,
        model,
        attemptResult,
        capture,
      } = last;

      // SW-2.6.4: Finalize logical request
      const finalized = await finalizeLogicalRequest(this.pool, {
        requestId,
        orgId,
        status: mapAttemptOutcomeToLogicalStatus(attemptResult.outcome),
        finalProvider,
        finalModel: model,
        attemptCount: attemptNumber,
        httpStatus: attemptResult.httpStatus,
        totalLatencyMs: attemptResult.durationMs,
        errorCode: attemptResult.errorCode,
      });

      if (capture) {
        const trace = capture;
        await withTenant(this.pool, orgId, async (client) => {
          await client.query(
            `INSERT INTO public.trace_payloads
               (request_id, org_id, request_body, response_text, truncated, expires_at)
             VALUES ($1, $2, $3::jsonb, $4, $5, clock_timestamp() + interval '168 hours')
             ON CONFLICT (request_id) DO NOTHING`,
            [
              requestId,
              orgId,
              trace.requestBody,
              attemptResult.outcome === 'completed' ? trace.response(redact) : null,
              trace.truncated,
            ],
          );
        }).catch(() => {
          // Optional trace storage must not turn a settled attempt into a failed response.
        });
      }

      return {
        requestId,
        attemptId,
        billingPeriod: logicalRequest.billingPeriod,
        logicalRequest: finalized.request,
        attemptResult,
      };
    } finally {
      await releasePrimaryProviderLease();
      // A failed release leaves a bounded lease. Preserve the admission outcome.
      await this.concurrency.release(requestLease).catch(() => {});
    }
  }
}

function resolveFallbackTarget(
  primaryPricing: ModelPricingEntry,
  processState: AdmissionProcess,
): string | undefined {
  const configured =
    processState.fallbackModels?.[`${primaryPricing.provider}:${primaryPricing.modelId}`] ??
    processState.fallbackModels?.[primaryPricing.modelId];
  if (configured) return configured;
  if (primaryPricing.fallbackModelId) return primaryPricing.fallbackModelId;
  if (
    processState.mockFallbackEnabled &&
    primaryPricing.provider === MOCK_PROVIDER &&
    primaryPricing.modelId === MOCK_DETERMINISTIC_MODEL.modelId
  ) {
    return MOCK_FALLBACK_MODEL.modelId;
  }
  return undefined;
}

function isAmbiguousCommitError(err: unknown): boolean {
  if (err instanceof TenantTransactionError && err.transactionOutcomeUncertain) {
    return true;
  }
  if (err && typeof err === 'object' && 'code' in err) {
    const code = String((err as { code?: unknown }).code);
    // 08xxx = PostgreSQL connection exception; 57P01/57P02/57P03 = admin/crash shutdown
    return code.startsWith('08') || code === '57P01' || code === '57P02' || code === '57P03';
  }
  return false;
}

function classifyPgAdmissionError(err: unknown): { code: string; httpStatus: number } {
  if (err instanceof VirtualKeyRevokedError) {
    return { code: 'KEY_REVOKED', httpStatus: 401 };
  }
  if (err instanceof VirtualKeyNotFoundError) {
    return { code: 'KEY_NOT_FOUND', httpStatus: 401 };
  }
  if (err instanceof EpochMismatchError || err instanceof EpochVerificationError) {
    return { code: 'GATEWAY_FENCED', httpStatus: 503 };
  }
  return { code: 'ADMISSION_FAILED', httpStatus: 500 };
}

function mapAttemptOutcomeToLua(outcome: AttemptOutcome): LuaAttemptOutcome {
  switch (outcome) {
    case 'completed':
      return 'succeeded';
    case 'client_aborted':
      return 'aborted';
    case 'interrupted':
      return 'interrupted';
    case 'pre_token_error':
    case 'pre_token_timeout':
    case 'mid_stream_error':
      return 'failed';
  }
}

function mapAttemptOutcomeToLogicalStatus(outcome: AttemptOutcome): TerminalLogicalRequestStatus {
  switch (outcome) {
    case 'completed':
      return 'completed';
    case 'client_aborted':
      return 'client_aborted';
    case 'interrupted':
      return 'interrupted';
    case 'pre_token_error':
    case 'pre_token_timeout':
    case 'mid_stream_error':
      return 'failed';
  }
}
