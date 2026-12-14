-- PITR restore verification against the synthetic dataset.
-- Expected state is exact, not "some rows exist": the CI/drill script
-- inserts a before-target row, captures the target time, inserts an
-- after-target row, and restores to the target. This script proves the
-- WAL replay stopped at the target: before present, after absent,
-- hash chain intact, RLS and role contract unchanged by the restore.
-- Fail-closed guard: CI/drill only, never production.
\set ON_ERROR_STOP on

DO $$
BEGIN
  IF current_setting('rout.ha_probe_allow', true) IS DISTINCT FROM '1' THEN
    RAISE EXCEPTION 'verify-restored.sql: rout.ha_probe_allow=1 vereist (alleen CI/drill)';
  END IF;
END $$;

DO $$
DECLARE
  n bigint;
  bad bigint;
BEGIN
  IF current_setting('server_version_num')::int / 10000 <> 18 THEN
    RAISE EXCEPTION 'verify FAILED: geen PostgreSQL 18 (%)', current_setting('server_version');
  END IF;
  IF current_setting('data_checksums') <> 'on' THEN
    RAISE EXCEPTION 'verify FAILED: data_checksums staat uit';
  END IF;

  SELECT count(*) INTO n FROM ha_probe.tenant_data;
  IF n <> 4 THEN RAISE EXCEPTION 'verify FAILED: tenant_data % rijen, verwacht 4', n; END IF;
  SELECT count(*) INTO n FROM ha_probe.tenant_data WHERE payload = 'before-target';
  IF n <> 1 THEN RAISE EXCEPTION 'verify FAILED: before-target rij ontbreekt na PITR'; END IF;
  SELECT count(*) INTO n FROM ha_probe.tenant_data WHERE payload = 'after-target';
  IF n <> 0 THEN RAISE EXCEPTION 'verify FAILED: after-target rij aanwezig, WAL replay schoot door het doel heen'; END IF;

  SELECT count(*) INTO n FROM ha_probe.audit_chain;
  IF n <> 4 THEN RAISE EXCEPTION 'verify FAILED: audit_chain % rijen, verwacht 4', n; END IF;

  -- Hash chain: every link points at the previous hash and every hash
  -- recomputes from prev_hash || payload.
  SELECT count(*) INTO bad FROM (
    SELECT prev_hash, payload, hash,
           lag(hash) OVER (ORDER BY id) AS lag_hash
    FROM ha_probe.audit_chain
  ) s
  WHERE hash <> encode(sha256(convert_to(prev_hash || payload, 'UTF8')), 'hex')
     OR (lag_hash IS NOT NULL AND prev_hash <> lag_hash)
     OR (lag_hash IS NULL AND prev_hash <> repeat('0', 64));
  IF bad <> 0 THEN
    RAISE EXCEPTION 'verify FAILED: hash-chain gebroken op % schakels', bad;
  END IF;

  -- Role contract survived the restore.
  SELECT count(*) INTO bad FROM pg_roles
  WHERE rolname IN ('rout_migrator', 'rout_admin', 'rout_app', 'rout_auth',
                    'rout_system', 'rout_runtime_app', 'rout_runtime_system')
    AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication);
  IF bad <> 0 THEN RAISE EXCEPTION 'verify FAILED: % rollen breder dan contract', bad; END IF;
  SELECT count(*) INTO bad FROM pg_roles
  WHERE rolname IN ('rout_app', 'rout_auth', 'rout_system') AND rolcanlogin;
  IF bad <> 0 THEN RAISE EXCEPTION 'verify FAILED: capability-rol kan inloggen'; END IF;
  SELECT count(*) INTO bad FROM pg_authid
  WHERE rolname IN ('rout_migrator', 'rout_admin', 'rout_runtime_app', 'replicator')
    AND rolpassword IS NOT NULL;
  IF bad <> 0 THEN RAISE EXCEPTION 'verify FAILED: wachtwoord op cert-only rol na restore'; END IF;
END $$;

-- RLS after restore: no context = no rows, tenant-a = exactly its rows.
BEGIN;
DO $$
DECLARE n bigint;
BEGIN
  EXECUTE 'set local role rout_app';
  SELECT count(*) INTO n FROM ha_probe.tenant_data;
  IF n <> 0 THEN RAISE EXCEPTION 'verify FAILED: RLS lekt % rijen zonder context', n; END IF;
  PERFORM set_config('rout.tenant_id', 'tenant-a', true);
  SELECT count(*) INTO n FROM ha_probe.tenant_data;
  IF n <> 3 THEN RAISE EXCEPTION 'verify FAILED: tenant-a ziet % rijen na PITR, verwacht 3', n; END IF;
  EXECUTE 'reset role';
END $$;
ROLLBACK;

\echo verify_restored_ok
