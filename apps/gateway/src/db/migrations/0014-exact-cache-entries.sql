-- 0014-exact-cache-entries.sql
-- SW-5.1.3: Tenant-isolated exact-response cache entries table with RLS and retention indexes.

SET ROLE gateway_owner;

CREATE TABLE exact_cache_entries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL,
  request_hmac TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  context_version TEXT NOT NULL,
  canonical_response JSONB NOT NULL,
  cache_format_version INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  CONSTRAINT fk_exact_cache_entries_org
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
  CONSTRAINT uq_exact_cache_entries_tenant_key
    UNIQUE (org_id, request_hmac, cache_format_version)
);

CREATE INDEX idx_exact_cache_entries_lookup
  ON exact_cache_entries (org_id, request_hmac, cache_format_version, expires_at);

CREATE INDEX idx_exact_cache_entries_retention
  ON exact_cache_entries (org_id, expires_at);

ALTER TABLE exact_cache_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE exact_cache_entries FORCE ROW LEVEL SECURITY;

CREATE POLICY exact_cache_entries_tenant_isolation ON exact_cache_entries
  AS PERMISSIVE
  FOR ALL
  TO PUBLIC
  USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
  WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

REVOKE ALL ON exact_cache_entries FROM PUBLIC, gateway_startup, gateway_app, gateway_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON exact_cache_entries TO gateway_app;
GRANT SELECT, DELETE ON exact_cache_entries TO gateway_worker;

RESET ROLE;
