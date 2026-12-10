# Phase 2 implementation evidence

Phase 2 covers durable admission, Redis accounting, epoch fencing, settlement, and recovery. The Gateway exercises these paths through the private synthetic dispatcher using the priced mock model. Public provider adapters and SSE routes belong to Phase 3.

## Review history

| Subphase | Review | Behavior under test |
| --- | --- | --- |
| 2.1 | [PR #25](https://github.com/silent-knight19/Switchyard/pull/25) | Bigint money, persisted and adapter outcomes, immutable UTC billing periods |
| 2.2 | [PR #27](https://github.com/silent-knight19/Switchyard/pull/27) | Singleton startup, lock-loss fencing, epoch and virtual-key revocation races |
| 2.3 | [PR #28](https://github.com/silent-knight19/Switchyard/pull/28) | Redis identity and generation checks, concurrent lazy hydration, verified publication |
| 2.4 | [PR #29](https://github.com/silent-knight19/Switchyard/pull/29) | Bounded preflight, conservation, idempotent transitions, cancellation proof |
| 2.5 | [PR #30](https://github.com/silent-knight19/Switchyard/pull/30) | Pre-key throttle primitives, scoped refunds and concurrency, strict privacy and capability policy |
| 2.6 | [PR #31](https://github.com/silent-knight19/Switchyard/pull/31) | Durable reservation before dispatch, safe rollback, lost COMMIT acknowledgement, pending completion |
| 2.7 | [PR #32](https://github.com/silent-knight19/Switchyard/pull/32) | Worker-role SQL settlement, post-COMMIT ACK, append-only adjustments, lost-job repair and bounded shutdown |

The prerequisite [cross-spawn fix](https://github.com/silent-knight19/Switchyard/pull/26) cleared the existing high-severity dependency audit gate.

## Reproduce verification

Run `pnpm install --frozen-lockfile`, then `pnpm format:check`, `pnpm lint`, `pnpm typecheck`, `pnpm test`, `pnpm build`, and `pnpm audit --audit-level=high`. Run `pnpm test:db` with Docker available for disposable PostgreSQL and Redis instances.

To exercise the recovery matrix and adjacent integration paths:

```sh
pnpm --filter @switchyard/gateway test:db \
  src/recovery/recovery.db.test.ts \
  src/lua/accounting.redis.db.test.ts \
  src/services/admission-orchestrator.db.test.ts \
  src/worker/persistence-worker.db.test.ts
```

The focused command passed 33 tests across four suites. The workspace test suite passed 808 tests, and the high-severity audit gate passed with one low-severity advisory.

The recovery tests exercise missing Redis state, an isolated flush and restart, noeviction OOM, a partial Lua mutation, a ledger writer holding the recovery lock, a draining callback with known usage, and UTC month isolation. They verify that the worker rebuilds against PostgreSQL under tenant restrictions and that admission resumes only after the rebuilt totals and holds match.

## Review boundaries

Recovery metrics are process-local and retain a bounded number of tenant-period observations. PostgreSQL remains the durable accounting source. A projection outside the supported Redis integer bounds keeps admission closed and requires operator review. The Phase 2 acceptance decision remains with the principal architect.
