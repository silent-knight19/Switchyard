# Switchyard

Multi-tenant AI Gateway and Control Plane with deterministic accounting, epoch-fenced singleton admission, and PostgreSQL + Redis durability.

## 1. Overview

Switchyard is a modular-monolith AI Gateway (`apps/gateway`), Next.js Control Plane (`apps/web`), shared domain package (`packages/shared`), and deterministic mock upstream (`apps/mock-upstream`).

Phase 4 is under integration review. The browser control plane, playground, additional provider runtime integration, and end-to-end benchmark evidence are not yet release accepted.

## 2. Architecture

- **Gateway (`apps/gateway`)**: Fastify HTTP/SSE server, virtual-key authentication, admission fencing, envelope-encrypted provider keys, and background settlement/recovery worker.
- **Control Plane (`apps/web`)**: Next.js 15 UI for organization settings, virtual keys, provider keys, traces, and playground.
- **Canonical Ledger (PostgreSQL)**: Single source of truth for organizations, virtual keys, logical requests, provider attempts, and financial ledger entries with `FORCE ROW LEVEL SECURITY`.
- **Hot Cache & Rate Limiting (Redis)**: Standalone Redis with `noeviction`, Lua-bounded accounting, and generation-fenced hydration.
- **Response Caching (Phase 5)**: Optional per-virtual-key **Exact Cache** (Redis) and **Semantic Cache** (PostgreSQL `pgvector` + local ONNX embedding worker pool), gated by global kill switches and `store_payloads` privacy policies. See [docs/CACHING.md](docs/CACHING.md).

## 3. Quick Start

```bash
pnpm install
docker compose up -d postgres redis
pnpm --filter @switchyard/shared build
pnpm test
```

## 4. Repository Layout

- `apps/gateway` — Fastify gateway, worker, migrations, and DB/Redis integration tests
- `apps/web` — Next.js control plane
- `apps/mock-upstream` — Deterministic mock upstream for fault and streaming tests
- `packages/shared` — Shared types, money/microdollar math, and pricing
- `bench/` — Benchmark scripts and raw JSON results (`bench/results/`)
- `docs/` — Architecture, security, runbooks (`docs/RUNBOOKS.md`), and benchmarks (`docs/BENCHMARKS.md`)

## 5. Configuration & Environment

See `.env.example` and `apps/gateway/src/config/schema.ts`. Production enforces:

- `MOCK_PROVIDER_ENABLED=false` and `DEMO_SEEDING_ENABLED=false`
- `COOKIE_SECURE=true`, `TLS_VERIFY=true`
- `REDIS_MAXMEMORY_POLICY=noeviction`
- Canonical HTTPS `BROWSER_ORIGIN` (no loopback)
- 32-byte unpadded `base64url` `MASTER_KEK_V1`

## 6. Database & Migrations

PostgreSQL migrations live in `apps/gateway/src/db/migrations/` (`0001` through `0013`) with role separation (`migrator`, `gateway_startup`, `gateway_control`, `gateway_app`).

## 7. Security & Tenant Isolation

- `FORCE ROW LEVEL SECURITY` on tenant-scoped tables
- Composite tenant foreign keys
- Session vs. virtual-key principal separation
- CSRF/origin validation and secret redaction in logs

## 8. Accounting & Durability

- Integer microdollars (`bigint` in TypeScript, bounded below `2^53` in Redis Lua)
- Pre-dispatch `reserved` row in PostgreSQL before upstream calls
- Idempotent ACK/settlement and conservative orphan/timeout recovery

## 9. Lifecycle & Fencing

- Single active Gateway enforced via PostgreSQL advisory lock + monotonically increasing `gateway_epoch`
- Bounded graceful shutdown (`GracefulShutdownManager`) on `SIGTERM`/`SIGINT`

## 10. Observability

- Structured Pino logging with automatic secret redaction
- Health endpoints: `/health/live` and `/health/ready`
- Traces and request summaries stored in PostgreSQL

## 11. Benchmark Status

The existing benchmark scripts are isolated synthetic experiments. They do not exercise the full Gateway, real PostgreSQL/Redis accounting, or the actual streaming proxy. Their results are not Switchyard performance measurements.

End-to-end SW-4.8.1–SW-4.8.3 benchmark verification remains outstanding. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## 12. Testing

- Unit tests: `pnpm test`
- PostgreSQL + Redis integration tests: `pnpm test:db`
- Formatting, lint, typecheck, build: `pnpm format:check && pnpm lint && pnpm typecheck && pnpm build`

## 13. Operations & Runbooks

See [docs/RUNBOOKS.md](docs/RUNBOOKS.md) for Gateway fencing/restart, Redis generation rebuild, stuck settlement recovery, accounting reconciliation, PG backup/restore, KEK recovery material, and pre-admission checks.

## 14. Deferred Work

- **SW-4.7.3 (Optional KEK Rotation)**: Explicitly deferred; single-version KEK (`MASTER_KEK_V1`) is active.

## 15. Contributing

Follow `AGENTS.md` and `.agents/rules/minimal-implementation.md`. Run `pnpm format:check && pnpm lint && pnpm typecheck && pnpm test` before opening a PR.

## 16. License

Proprietary / Internal.

## 17. Support

Contact the Switchyard platform engineering team.
