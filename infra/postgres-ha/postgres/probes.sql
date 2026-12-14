-- Deny-by-default role probes against the synthetic schema.
-- Run as superuser after roles.sql + synthetic.sql, in CI or the
-- staging drill only (same fail-closed guard as synthetic.sql).
-- Every "denied" probe must fail with 42501 (insufficient_privilege);
-- anything else — success, or a different error — fails this script.
-- Sideways SET ROLE between capability roles cannot be probed from a
-- superuser session; CI proves that over real per-role mTLS logins.
\set ON_ERROR_STOP on

DO $$
BEGIN
  IF current_setting('rout.ha_probe_allow', true) IS DISTINCT FROM '1' THEN
    RAISE EXCEPTION 'probes.sql: rout.ha_probe_allow=1 vereist (alleen CI/drill)';
  END IF;
END $$;

BEGIN;

CREATE OR REPLACE FUNCTION pg_temp.expect_denied(p_role text, p_sql text)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('set local role %I', p_role);
  BEGIN
    EXECUTE p_sql;
  EXCEPTION WHEN insufficient_privilege THEN
    EXECUTE 'reset role';
    RETURN;
  END;
  EXECUTE 'reset role';
  RAISE EXCEPTION 'probe FAILED: % mocht dit niet kunnen: %', p_role, p_sql;
END $$;

CREATE OR REPLACE FUNCTION pg_temp.expect_ok(p_role text, p_sql text)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('set local role %I', p_role);
  EXECUTE p_sql;
  EXECUTE 'reset role';
END $$;

-- DDL: only rout_migrator. App, admin and system must all be refused.
SELECT pg_temp.expect_denied('rout_app', 'create table public.ha_probe_evil (x int)');
SELECT pg_temp.expect_denied('rout_admin', 'create table public.ha_probe_evil (x int)');
SELECT pg_temp.expect_denied('rout_system', 'create table public.ha_probe_evil (x int)');
SELECT pg_temp.expect_denied('rout_app', 'alter table ha_probe.tenant_data disable row level security');
SELECT pg_temp.expect_denied('rout_admin', 'drop table ha_probe.audit_chain');
SELECT pg_temp.expect_ok('rout_migrator', 'create table ha_probe.ddl_probe (x int)');
SELECT pg_temp.expect_ok('rout_migrator', 'drop table ha_probe.ddl_probe');

-- Audit append-only: no UPDATE/DELETE for app or admin, ever.
SELECT pg_temp.expect_denied('rout_app', 'update ha_probe.audit_chain set payload = ''x''');
SELECT pg_temp.expect_denied('rout_app', 'delete from ha_probe.audit_chain');
SELECT pg_temp.expect_denied('rout_admin', 'update ha_probe.audit_chain set payload = ''x''');
SELECT pg_temp.expect_denied('rout_admin', 'delete from ha_probe.audit_chain');
SELECT pg_temp.expect_ok('rout_admin',
  'insert into ha_probe.audit_chain (prev_hash, payload, hash) values (repeat(''0'',64), ''probe'', repeat(''f'',64))');

-- Admin: read + append, no mutation of tenant rows.
SELECT pg_temp.expect_denied('rout_admin', 'update ha_probe.tenant_data set payload = ''x''');
SELECT pg_temp.expect_denied('rout_admin', 'delete from ha_probe.tenant_data');
SELECT pg_temp.expect_ok('rout_admin', 'select count(*) from ha_probe.tenant_data');

-- System: no direct table access at all (definer-only in production).
SELECT pg_temp.expect_denied('rout_system', 'select count(*) from ha_probe.tenant_data');
SELECT pg_temp.expect_denied('rout_system', 'select count(*) from ha_probe.audit_chain');
SELECT pg_temp.expect_denied('rout_system', 'insert into ha_probe.tenant_data (tenant_id, payload) values (''t'', ''x'')');

-- Escalation: no role may grant itself anything or become superuser.
SELECT pg_temp.expect_denied('rout_app', 'grant rout_system to rout_app');
SELECT pg_temp.expect_denied('rout_admin', 'alter role rout_admin superuser');
SELECT pg_temp.expect_denied('rout_migrator', 'alter role rout_migrator superuser');

-- RLS: app without tenant context sees nothing; with tenant-a context
-- exactly tenant-a rows; writing another tenant's row is refused.
DO $$
DECLARE n bigint;
BEGIN
  EXECUTE 'set local role rout_app';
  SELECT count(*) INTO n FROM ha_probe.tenant_data;
  IF n <> 0 THEN RAISE EXCEPTION 'probe FAILED: rout_app zonder context ziet % rijen', n; END IF;
  PERFORM set_config('rout.tenant_id', 'tenant-a', true);
  SELECT count(*) INTO n FROM ha_probe.tenant_data;
  IF n <> 2 THEN RAISE EXCEPTION 'probe FAILED: tenant-a context ziet % rijen, verwacht 2', n; END IF;
  SELECT count(*) INTO n FROM ha_probe.tenant_data WHERE tenant_id = 'tenant-b';
  IF n <> 0 THEN RAISE EXCEPTION 'probe FAILED: tenant-b lekt naar tenant-a context'; END IF;
  EXECUTE 'reset role';
END $$;
SELECT pg_temp.expect_denied('rout_app',
  'insert into ha_probe.tenant_data (tenant_id, payload) values (''tenant-b'', ''evil'')');

-- Admin reads across tenants (portal), still without mutation rights
-- (proven above).
DO $$
DECLARE n bigint;
BEGIN
  EXECUTE 'set local role rout_admin';
  SELECT count(*) INTO n FROM ha_probe.tenant_data;
  IF n <> 3 THEN RAISE EXCEPTION 'probe FAILED: rout_admin ziet % tenant-rijen, verwacht 3', n; END IF;
  EXECUTE 'reset role';
END $$;

ROLLBACK;
\echo probes_ok
