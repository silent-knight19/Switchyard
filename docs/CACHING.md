# Switchyard Response Caching (Phase 5)

Switchyard supports two optional, tenant-isolated response caching layers for `/v1/chat/completions`:
1. **Exact Cache** (Redis)
2. **Semantic Cache** (PostgreSQL + `pgvector` + local ONNX embedding worker pool)

Both layers are **opt-in per virtual key** and gated by **global kill switches**.

---

## 1. Exact Cache (Redis)

- **Keying**: Canonical SHA-256 hash of normalized request parameters (model, messages, temperature, max_tokens, etc.) scoped to the organization/virtual-key policy boundary.
- **Storage**: Standalone Redis with configurable TTL.
- **Eligibility**:
  - Global exact cache kill switch must be enabled.
  - Virtual key must have `exact_cache_enabled = true`.
  - Request must be deterministic/eligible (e.g., non-streaming or cache-eligible parameters, no `Cache-Control: no-store` bypass).
- **Trace Status**: `exact_hit` on hit, `miss` on miss, `bypass` when skipped/ineligible.

---

## 2. Semantic Cache (PostgreSQL + pgvector + ONNX)

- **Embeddings**: Generated locally in-process via a bounded **ONNX worker pool** (no external embedding API calls or provider secrets required).
- **Vector Store**: Stored in PostgreSQL using `pgvector` with tenant/org isolation (`FORCE RLS` and composite tenant keys).
- **Lookup**: Cosine similarity search against cached prompt embeddings for the same org and model, requiring similarity >= configured threshold.
- **Eligibility**:
  - Global semantic cache kill switch must be enabled.
  - Virtual key must have `semantic_cache_enabled = true`.
  - **Privacy requirement**: `store_payloads` must be enabled (i.e., `privacy_policy` must **not** be `zero_retention`).
  - PII redaction (when `redact_pii` is active) runs before embedding/caching.
- **Trace Status**: `semantic_hit` on hit.

---

## 3. Privacy, Retention & Kill Switches

- **Opt-In by Default**: Both `exact_cache_enabled` and `semantic_cache_enabled` default to `false` on new virtual keys.
- **Zero Retention**: Virtual keys with `privacy_policy = 'zero_retention'` cannot use semantic caching because `store_payloads` is disabled.
- **Global Kill Switches**: Operators can disable exact or semantic caching globally via gateway configuration, overriding per-key opt-in flags immediately.

---

## 4. Observability & Accounting

- Every request trace records `cache_status` (`miss`, `exact_hit`, `semantic_hit`, or `bypass`) in PostgreSQL and exposes it in the Control Plane Traces Explorer (`apps/web`).
- Cache hits (`exact_hit`, `semantic_hit`) short-circuit upstream provider dispatch and incur zero upstream provider cost.

---

## 5. Known Limitations

- Semantic cache requires `pgvector` extension in PostgreSQL and ONNX model artifacts available to the gateway worker pool.
- Requests with `zero_retention` privacy policy cannot use semantic caching.
- Streaming/tool-use/non-deterministic requests may bypass caching depending on eligibility rules.
