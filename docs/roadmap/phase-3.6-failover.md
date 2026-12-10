# Phase 3.6 circuit breaker and fallback

The per-organization/provider Redis circuit opens after five consecutive eligible upstream
failures. A valid Retry-After opens it until at least the indicated time within the supported
24-hour window. A successful attempt clears consecutive failures. Caller errors, client aborts
and shutdown do not trip the breaker. After cooldown, one half-open probe owns an expiring
Redis lease. An expired owner cannot close a newer probe.

Set `MOCK_PROVIDER_ENABLED=true` and `MOCK_FALLBACK_ENABLED=true` to test the one-step fallback
from `mock-deterministic-v1` to `mock-deterministic-fallback-v1`. The caller key must allow both.
The OpenAI profile has no configured alternate model. An open circuit suppresses another
dispatch to the same provider.

The fallback can only run after the primary was aborted and staged for settlement, provided
the request is live, the fault is retryable, and no content was emitted. It creates a fresh
attempt ID, rechecks key/epoch admission, and reserves its own estimate under the existing
logical request. A failed fallback reservation preserves the primary cost and finalizes the
logical request with the number of admitted attempts. The integration demo covers successful
fallback, insufficient remaining budget, post-content failure, Retry-After, and half-open
probe contention.
