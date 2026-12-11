# Phase 5 Completion Evidence — Response Caching (Exact & Semantic)

## Scope

Phase 5 implements opt-in response caching for Switchyard:
- **Subphase 5.1**: Exact response cache in Redis (`exact_cache_enabled`, canonical request hashing, TTL, eligibility guards).
- **Subphase 5.2**: Semantic response cache in PostgreSQL (`pgvector`) with local ONNX embedding worker pool (`semantic_cache_enabled`, `store_payloads` privacy gate, tenant isolation).
- **Subphase 5.3**: Control-plane UI (`apps/web`) opt-in controls, trace `cache_status` display (`miss`, `exact_hit`, `semantic_hit`, `bypass`), and Phase 5 documentation.

## Frontend & Documentation Deliverables (SW-5.3.3)

- `apps/web/src/lib/types.ts`: Added `CacheStatus`, `exactCacheEnabled`, `semanticCacheEnabled`, and `storePayloads` to `VirtualKeyPolicy` and `CreateVirtualKeyRequest`.
- `apps/web/src/components/VirtualKeysPanel.tsx`: Replaced disabled v1 cache placeholder with `exactCacheEnabled` and `semanticCacheEnabled` opt-in controls (create + edit policy + table column), including global kill-switch and `store_payloads` (`zero_retention`) privacy guardrails.
- `apps/web/src/components/TracesExplorerPanel.tsx`: Added `Cache` column in trace list and `Cache Status` row in request detail view.
- `docs/CACHING.md`: Documented exact cache, semantic cache, ONNX worker pool, `pgvector`, privacy/retention, kill switches, observability, and limitations.
- `README.md`: Updated with Phase 5 caching architecture summary and link to `docs/CACHING.md`.

## Verification

- `pnpm --filter @switchyard/web typecheck`: passed (`tsc --noEmit`, exit code 0).
- `pnpm --filter @switchyard/web test`: passed (`vitest run --passWithNoTests`, 6 test files, 23 tests passed, exit code 0).
