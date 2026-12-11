-- 0015-semantic-cache-entries.sql
-- SW-5.2.1: Tenant-isolated semantic cache entries table with pgvector, RLS, and retention indexes.

CREATE EXTENSION IF NOT EXISTS vector;

SET ROLE gateway_owner;

CREATE TABLE semantic_cache_entries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL,
  context_hash TEXT NOT NULL,
  prompt_text TEXT NOT NULL,
  embedding vector(384) NOT NULL,
  canonical_response JSONB NOT NULL,
  embedding_model TEXT NOT NULL,
  cache_format_version INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  CONSTRAINT fk_semantic_cache_entries_org
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE INDEX idx_semantic_cache_entries_context
  ON semantic_cache_entries (org_id, context_hash, cache_format_version, expires_at);

CREATE INDEX idx_semantic_cache_entries_retention
  ON semantic_cache_entries (org_id, expires_at);

ALTER TABLE semantic_cache_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE semantic_cache_entries FORCE ROW LEVEL SECURITY;

CREATE POLICY semantic_cache_entries_tenant_isolation ON semantic_cache_entries
  AS PERMISSIVE
  FOR ALL
  TO PUBLIC
  USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
  WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

REVOKE ALL ON semantic_cache_entries FROM PUBLIC, gateway_startup, gateway_app, gateway_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON semantic_cache_entries TO gateway_app;
GRANT SELECT, DELETE ON semantic_cache_entries TO gateway_worker;

RESET ROLE;
