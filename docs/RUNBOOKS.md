# Switchyard Operational Runbooks (SW-4.7.4)

> **Note:** No production credentials, passwords, or real KEKs appear in this document. Replace `<PLACEHOLDER>` values from your secret manager.

## 1. Gateway Fencing & Restart

**Symptom:** Gateway fails to start with `SingletonLockContentionError` or stale requests are rejected with `EpochMismatchError`.

1. Verify no old Gateway process is still running:
   ```bash
   pgrep -af "switchyard/gateway"
   ```
2. If an old process is hung, send `SIGTERM` and wait up to `SHUTDOWN_TIMEOUT_MS` (default 5000ms) before `SIGKILL`:
   ```bash
   kill -TERM <PID>
   ```
3. Verify the PostgreSQL singleton advisory lock is released:
   ```sql
   SELECT pid, mode, granted FROM pg_locks WHERE locktype = 'advisory';
   ```
4. Start the new Gateway instance. It will acquire the singleton lock, increment `gateway_epoch` in PostgreSQL, and fence out any prior epoch.

## 2. Redis Generation Rebuild

**Symptom:** Redis restarted, flushed, or `redis_generation` mismatch detected.

1. Keep admission closed (`503 Service Unavailable` / `recovering` state) until hydration completes.
2. Verify Redis `maxmemory-policy` is `noeviction`:
   ```bash
   redis-cli CONFIG GET maxmemory-policy
   ```
3. Trigger/allow the Gateway's `runGlobalStagedRebuild` on startup to hydrate active balances, rate-limit windows, and increment `redis_generation`.
4. Confirm `health/ready` returns `200 OK` before reopening admission.

## 3. Stuck Settlement Jobs & Interrupted Provider Attempts

**Symptom:** `logical_requests` or `provider_attempts` remain in `reserved` state after a crash or upstream timeout.

1. Inspect stuck `reserved` attempts older than the request timeout:
   ```sql
   SELECT id, logical_request_id, org_id, gateway_epoch, created_at
   FROM provider_attempts
   WHERE status = 'reserved'
     AND created_at < NOW() - INTERVAL '5 minutes';
   ```
2. Ensure the worker process (`worker-main`) is running; its orphan sweeper and timeout recovery loop conservatively settle or release expired holds without double-charging.
3. Never manually `DELETE` or `UPDATE` ledger rows directly; use the reconciliation path so `balance_microdollars` and ledger entries stay consistent.

## 4. Accounting Reconciliation

**Symptom:** Discrepancy suspected between `organizations.balance_microdollars` and settled `logical_requests` / `ledger_entries`.

1. Run reconciliation check in read-only mode against PostgreSQL:
   ```sql
   SELECT o.id, o.balance_microdollars
   FROM organizations o
   ORDER BY o.updated_at DESC
   LIMIT 20;
   ```
2. Verify no active `reserved` holds are from a dead `gateway_epoch`.
3. If Redis cached balances diverged, trigger a Redis generation rebuild (see Runbook 2) so Redis is re-hydrated from PostgreSQL's canonical ledger.

## 5. PostgreSQL Backup & Restore

1. **Backup (logical):**
   ```bash
   pg_dump --format=custom --no-owner --no-acl -h <PG_HOST> -U <MIGRATOR_USER> -d switchyard -f switchyard_$(date +%Y%m%d_%H%M%S).dump
   ```
2. **Restore:**
   - Stop all Gateway and Worker instances first (admission closed).
   - Restore into a clean database, then run migrations and role provisioning (`gateway_app`, `gateway_control`, `gateway_startup`, `migrator`).
   - Clear Redis (`FLUSHALL`) so Redis re-hydrates from the restored PostgreSQL state on Gateway boot.

## 6. Required KEK Recovery Material & Deferred Rotation (SW-4.7.3)

- **Required Material:** `MASTER_KEK_V1` (32-byte unpadded `base64url` key) and `ACTIVE_KEK_VERSION=1` must be backed up in your secret manager. Without `MASTER_KEK_V1`, encrypted provider credentials cannot be decrypted.
- **SW-4.7.3 (Optional KEK Rotation):** Explicitly **DEFERRED**. Do not attempt ad-hoc KEK rotation in production; multi-version re-encryption of stored DEKs is deferred to a future phase.

## 7. Recovery Verification Before Reopening Admission

Before routing live traffic back to the Gateway:
1. `GET /health/live` returns `200 OK`.
2. `GET /health/ready` returns `200 OK` (PostgreSQL, Redis, and `redis_generation` verified).
3. `gateway_epoch` has incremented and no prior Gateway process holds the singleton lock.
4. `MOCK_PROVIDER_ENABLED=false` and `DEMO_SEEDING_ENABLED=false` in production.
