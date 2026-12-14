-- Synthetic tenant + audit data for CI and the staging restore drill.
-- NEVER production data, and fail-closed: refuses to run unless the
-- caller explicitly sets rout.ha_probe_allow=1 in the same session, so
-- pointing psql at the wrong database cannot create or drop anything.
-- Run as superuser after roles.sql; objects are created as
-- rout_migrator so default privileges and ownership match production
-- shape (migrator owns, app does DML under RLS, admin appends only).
\set ON_ERROR_STOP on

DO $$
BEGIN
  IF current_setting('rout.ha_probe_allow', true) IS DISTINCT FROM '1' THEN
    RAISE EXCEPTION 'synthetic.sql: rout.ha_probe_allow=1 vereist (alleen CI/drill)';
  END IF;
END $$;

DROP SCHEMA IF EXISTS ha_probe CASCADE;
CREATE SCHEMA ha_probe AUTHORIZATION rout_migrator;
GRANT USAGE ON SCHEMA ha_probe TO rout_app, rout_admin, rout_system;

SET ROLE rout_migrator;

CREATE TABLE ha_probe.tenant_data (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id text NOT NULL,
  payload text NOT NULL
);
ALTER TABLE ha_probe.tenant_data ENABLE ROW LEVEL SECURITY;
ALTER TABLE ha_probe.tenant_data FORCE ROW LEVEL SECURITY;
-- App sees only its tenant context; no context means no rows.
CREATE POLICY tenant_data_app ON ha_probe.tenant_data
  TO rout_app
  USING (tenant_id = current_setting('rout.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('rout.tenant_id', true));
-- Admin reads across tenants for the portal, but the grants below give
-- it no UPDATE/DELETE anywhere.
CREATE POLICY tenant_data_admin ON ha_probe.tenant_data
  TO rout_admin USING (true);
CREATE POLICY tenant_data_migrator ON ha_probe.tenant_data
  TO rout_migrator USING (true) WITH CHECK (true);

CREATE TABLE ha_probe.audit_chain (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  prev_hash text NOT NULL,
  payload text NOT NULL,
  hash text NOT NULL
);
ALTER TABLE ha_probe.audit_chain ENABLE ROW LEVEL SECURITY;
ALTER TABLE ha_probe.audit_chain FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_chain_read ON ha_probe.audit_chain
  TO rout_app, rout_admin USING (true);
CREATE POLICY audit_chain_migrator ON ha_probe.audit_chain
  TO rout_migrator USING (true) WITH CHECK (true);

-- Explicit grants for the probe schema (default privileges in
-- roles.sql cover schema public; this schema states its own).
GRANT SELECT, INSERT, UPDATE, DELETE ON ha_probe.tenant_data TO rout_app;
GRANT SELECT, INSERT ON ha_probe.tenant_data TO rout_admin;
GRANT SELECT, INSERT ON ha_probe.audit_chain TO rout_app, rout_admin;
-- Audit is append-only for every runtime role: even the app, which has
-- full DML elsewhere, may not rewrite or delete history.
REVOKE UPDATE, DELETE ON ha_probe.audit_chain FROM rout_app, rout_admin;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA ha_probe TO rout_app, rout_admin;
-- rout_system deliberately gets nothing: definer-only in production,
-- no direct table access here either.

INSERT INTO ha_probe.tenant_data (tenant_id, payload) VALUES
  ('tenant-a', 'synthetic-a-1'),
  ('tenant-a', 'synthetic-a-2'),
  ('tenant-b', 'synthetic-b-1');

-- Hash chain: hash = sha256(prev_hash || payload), genesis prev is 64
-- zeroes. verify-restored.sql recomputes every link after PITR.
INSERT INTO ha_probe.audit_chain (prev_hash, payload, hash)
SELECT prev, payload,
       encode(sha256(convert_to(prev || payload, 'UTF8')), 'hex')
FROM (VALUES
  (repeat('0', 64), 'genesis'),
  (encode(sha256(convert_to(repeat('0', 64) || 'genesis', 'UTF8')), 'hex'), 'event-2')
) AS v(prev, payload);
INSERT INTO ha_probe.audit_chain (prev_hash, payload, hash)
SELECT hash, 'event-3',
       encode(sha256(convert_to(hash || 'event-3', 'UTF8')), 'hex')
FROM ha_probe.audit_chain ORDER BY id DESC LIMIT 1;

RESET ROLE;
