-- VaST Compliance — PostgreSQL production schema (Sprint 1)
-- Apply in ap-south-1 (Mumbai). RLS is defence-in-depth behind app checks.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE tenants(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, industry TEXT,
  sdf BOOLEAN DEFAULT FALSE, residency TEXT DEFAULT 'India (ap-south-1)',
  status TEXT DEFAULT 'Active', frameworks JSONB DEFAULT '[]',
  created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE users(
  id BIGSERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, name TEXT, mfa_secret TEXT);
CREATE TABLE memberships(
  user_id BIGINT REFERENCES users(id), tenant_id TEXT REFERENCES tenants(id),
  role TEXT NOT NULL, access_from DATE, access_until DATE,
  PRIMARY KEY(user_id, tenant_id, role));
CREATE TABLE catalogue(code TEXT PRIMARY KEY, name TEXT NOT NULL, category TEXT, phase INT);
CREATE TABLE subscriptions(
  tenant_id TEXT REFERENCES tenants(id), service_code TEXT REFERENCES catalogue(code),
  status TEXT DEFAULT 'Active', grace_until DATE,
  PRIMARY KEY(tenant_id, service_code));
CREATE TABLE subscription_requests(
  id BIGSERIAL PRIMARY KEY, tenant_id TEXT, service_code TEXT,
  requested_by TEXT, status TEXT DEFAULT 'Pending', created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE price_map(service_code TEXT PRIMARY KEY, configured BOOLEAN DEFAULT FALSE);
CREATE TABLE audit_log(
  id BIGSERIAL PRIMARY KEY, ts TIMESTAMPTZ DEFAULT now(), actor TEXT,
  tenant_id TEXT, action TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
REVOKE UPDATE, DELETE ON audit_log FROM PUBLIC;  -- append-only

-- Sprint 3+ tables (created now so RLS pattern is uniform):
CREATE TABLE tenant_controls(
  tenant_id TEXT REFERENCES tenants(id), uid TEXT, status TEXT,
  owner TEXT, due DATE, justification TEXT, accepted_evidence INT DEFAULT 0,
  PRIMARY KEY(tenant_id, uid));
CREATE TABLE checklist_items(
  tenant_id TEXT REFERENCES tenants(id), ref_id TEXT, status TEXT DEFAULT 'Open',
  owner TEXT, due DATE, justification TEXT, approver TEXT, ticket_id TEXT,
  PRIMARY KEY(tenant_id, ref_id));
CREATE TABLE evidence(
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id TEXT REFERENCES tenants(id),
  control_uid TEXT, name TEXT, object_key TEXT, sha256 TEXT, version INT DEFAULT 1,
  status TEXT DEFAULT 'Pending review', test_flag BOOLEAN DEFAULT FALSE,
  created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE tickets(
  id TEXT PRIMARY KEY, tenant_id TEXT REFERENCES tenants(id), source TEXT,
  control_uid TEXT, priority TEXT, owner TEXT, due DATE, status TEXT DEFAULT 'Open');
CREATE INDEX idx_checklist_due ON checklist_items(tenant_id, status, due);
CREATE INDEX idx_tickets_due ON tickets(tenant_id, status, due);
CREATE INDEX idx_evidence_tenant ON evidence(tenant_id, control_uid, status);

-- Row-Level Security: app sets app.tenant_id per request from the JWT claim.
DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['subscriptions','tenant_controls','checklist_items','evidence','tickets']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_setting(''app.tenant_id'', true))', t);
  END LOOP;
END $$;
