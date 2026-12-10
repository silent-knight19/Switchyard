# Phase 3 streaming and provider acceptance

Run `pnpm install --frozen-lockfile` and `pnpm test:phase3` with the pinned Node and pnpm
versions and a reachable Docker daemon. This runs the workspace contracts and database suites.
For the focused disposable Gateway/mock demonstration, run `pnpm test:mock-demo`.

## Streaming and privacy evidence

| Architecture §21.4 check | Reproducible evidence |
| --- | --- |
| Split UTF-8, BOM, CR/LF variants, comments, multiline data, terminal framing, partial EOF | Gateway SSE parser tests |
| Line, event, total stream, and nonstream body size limits | SSE parser and Gateway response transport tests, including estimated settlement in the admission integration suite |
| Redirect refusal and header allowlists | HTTPS transport contract tests and loopback request/response header isolation |
| Successful SSE/JSON, one terminal marker, socket teardown and shutdown | Gateway chat transport and authenticated mock demo |
| Backpressure and process RSS | Deterministic drain/read-ahead test and 16 MiB loopback stream with a paused reader |
| Payload redaction and storage opt-out | Privacy fixtures and PostgreSQL trace assertions in the admission integration suite |
| One-step failover before content, distinct attempt identity and cost, no failover after content | Admission and chat transport test suites |

The loopback memory test is a regression bound under a fixed fixture, with an RSS growth ceiling
of 96 MiB. It is not production capacity evidence.

## Failure and settlement matrix

| Injected condition | Observable invariant |
| --- | --- |
| Initial budget denial, revoked key, epoch/fence mismatch, conclusive rollback | No upstream dispatch. A known rolled-back hold can be cancelled. |
| Ambiguous attempt-admission commit | No upstream dispatch. The hold remains for recovery. |
| Primary timeout and successful fallback | The primary signal is aborted before fallback. PostgreSQL sees a second reserved attempt with an independent ID. |
| Insufficient fallback budget | The primary remains billable and there is no second dispatch. |
| Partial response or disconnect | There is no fallback after content. The downstream closes or receives a sanitized terminal error. |
| Estimated primary and confirmed fallback | Both terminal attempts reconcile with Redis. Repeated ACK cannot increment spend twice. |
| PostgreSQL commit followed by failed ACK | Pending Redis state survives. Replaying the worker handler ACKs the committed cost once. |
| Stale attempts and rebuild | The recovery and persistence integration suites verify Redis reconciliation against PostgreSQL. |

## Provider limits and deployment scope

The mock is loopback-only in a nonproduction profile. The OpenAI profile is opt-in with
a tenant vault credential, one pinned text-only chat model, and a fixed TLS endpoint. Only
the mock profile has a configured alternate model. The optional credentialed OpenAI smoke
is a separate test and is skipped by default. See the Phase 3.5 and 3.6 documents for the
verified model, pricing window, feature switches, and retry behavior.

Missing authoritative usage can leave estimated cost. Upstream execution and durable settlement
are separate failure domains. Recovery reconciles the ledger, and the test evidence does not
establish a guarantee against provider-side charges or production readiness. Regex masking is
best effort and trace expiry metadata requires a retention job for physical deletion.
