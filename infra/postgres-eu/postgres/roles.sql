-- Cluster bootstrap for the EU-PostgreSQL Pad A node (single dedicated
-- DB node, docs/POSTGRES-EU-PAD-A.md). Run ONCE as superuser against
-- database "rout" on a FRESH cluster, before restore/replay. This is
-- not a migration and must never run against Neon/production.
--
-- Four cluster roles, one job each:
--   rout_owner   NOLOGIN. Owns every object. DDL happens by SET ROLE
--                from rout_migrator, so objects never end up owned by
--                a login that could be stolen.
--   rout_app     NOLOGIN capability (db/0309), beside rout_auth,
--                rout_system and rout_omni_worker. Runtime logins
--                rout_runtime_app/auth/system are INHERIT FALSE and
--                members of exactly one capability, so SET ROLE
--                sideways to another capability fails with 42501.
--   rout_admin   Break-glass audit reader. Normally NOLOGIN; a
--                ceremony flips LOGIN on with its own client
--                certificate and flips it back after. No DDL, no
--                UPDATE/DELETE anywhere, NOBYPASSRLS.
--   rout_backup  pgBackRest only, local socket only (pg_hba). Exactly
--                the backup functions + settings visibility below.
--                Deliberately NOT pg_read_all_data: pgBackRest copies
--                data files as the OS user, it never reads rows over
--                SQL, so a stolen backup login reads no table.
--
-- Differences from infra/postgres-ha/postgres/roles.sql, on purpose:
-- no replicator/rout_rewind (single node, no streaming replica), no
-- synchronous_commit=remote_apply (with no replica that would stall
-- every commit), and no default DML grants to rout_app (Pad A is
-- deny-by-default: every migration grants explicitly, exactly like
-- db/0309 onward already does).
--
-- No passwords anywhere: PASSWORD NULL, cert auth only
-- (hostssl ... clientcert=verify-full, CN = role name) for network
-- logins; rout_backup additionally only via the local socket.
-- Idempotent: safe to re-run; re-running also flips rout_admin back
-- to NOLOGIN, which is the fail-closed direction.
\set ON_ERROR_STOP on

DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['rout_owner', 'rout_app', 'rout_auth',
                           'rout_system', 'rout_omni_worker', 'rout_admin'] LOOP
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION', r);
    END IF;
  END LOOP;
  FOREACH r IN ARRAY ARRAY['rout_migrator', 'rout_backup', 'rout_runtime_app',
                           'rout_runtime_auth', 'rout_runtime_system'] LOOP
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION', r);
    END IF;
  END LOOP;
END $$;

-- Pin attributes even if a role pre-existed with wider rights.
ALTER ROLE rout_owner NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_app NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_auth NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_system NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_omni_worker NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_admin NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_migrator LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_backup LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_runtime_app LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_runtime_auth LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_runtime_system LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;

-- Cert auth only: no password may exist for any of these roles.
ALTER ROLE rout_migrator PASSWORD NULL;
ALTER ROLE rout_admin PASSWORD NULL;
ALTER ROLE rout_backup PASSWORD NULL;
ALTER ROLE rout_runtime_app PASSWORD NULL;
ALTER ROLE rout_runtime_auth PASSWORD NULL;
ALTER ROLE rout_runtime_system PASSWORD NULL;

-- Memberships: exactly one capability per runtime login; migrator may
-- SET ROLE rout_owner (INHERIT FALSE, so DDL rights are never active
-- by accident in a plain migrator session). Nobody else inherits a
-- capability: admin/backup/migrator must never silently gain the
-- app/auth/system definer surface.
GRANT rout_app TO rout_runtime_app;
GRANT rout_auth TO rout_runtime_auth;
GRANT rout_system TO rout_runtime_system;
GRANT rout_owner TO rout_migrator WITH INHERIT FALSE, SET TRUE;
REVOKE rout_app FROM rout_admin, rout_backup, rout_migrator, rout_runtime_auth, rout_runtime_system;
REVOKE rout_auth FROM rout_admin, rout_backup, rout_migrator, rout_runtime_app, rout_runtime_system;
REVOKE rout_system FROM rout_admin, rout_backup, rout_migrator, rout_runtime_app, rout_runtime_auth;
REVOKE rout_owner FROM rout_admin, rout_backup, rout_runtime_app, rout_runtime_auth, rout_runtime_system;

-- pgBackRest non-superuser backup (PostgreSQL 15+): settings
-- visibility, checkpoint for start-fast, and the four backup
-- functions. Nothing else. Restore is an operator ceremony as
-- superuser on a scratch node, never rout_backup.
GRANT pg_read_all_settings TO rout_backup;
GRANT pg_checkpoint TO rout_backup;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_backup_start(text, boolean) TO rout_backup;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_backup_stop(boolean) TO rout_backup;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_switch_wal() TO rout_backup;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_create_restore_point(text) TO rout_backup;

-- Connection limits: a compromised or looping client cannot exhaust
-- the cluster. PgBouncer pools stay well under the app cap.
ALTER ROLE rout_migrator CONNECTION LIMIT 5;
ALTER ROLE rout_admin CONNECTION LIMIT 5;
ALTER ROLE rout_backup CONNECTION LIMIT 5;
ALTER ROLE rout_runtime_app CONNECTION LIMIT 60;
ALTER ROLE rout_runtime_auth CONNECTION LIMIT 20;
ALTER ROLE rout_runtime_system CONNECTION LIMIT 20;

-- Session guardrails where a runaway query is never legitimate.
ALTER ROLE rout_admin SET statement_timeout = '30s';
ALTER ROLE rout_admin SET lock_timeout = '5s';
ALTER ROLE rout_admin SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE rout_admin SET search_path = public, pg_catalog;
ALTER ROLE rout_migrator SET lock_timeout = '10s';
ALTER ROLE rout_migrator SET idle_in_transaction_session_timeout = '300s';
ALTER ROLE rout_migrator SET search_path = public, pg_catalog;
ALTER ROLE rout_runtime_system SET statement_timeout = '120s';
ALTER ROLE rout_runtime_system SET idle_in_transaction_session_timeout = '60s';

-- Database and schema: PUBLIC gets nothing. Only rout_owner (via
-- migrator SET ROLE) creates objects; everyone else gets USAGE and
-- must go through grants or definers. rout_backup gets CONNECT only
-- (pgBackRest connects to "postgres" by default and to "rout" for
-- stanza checks) and no schema rights at all.
REVOKE ALL ON DATABASE rout FROM PUBLIC;
GRANT CONNECT ON DATABASE rout TO rout_migrator, rout_admin, rout_backup,
  rout_runtime_app, rout_runtime_auth, rout_runtime_system;
GRANT CONNECT ON DATABASE postgres TO rout_backup;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO rout_app, rout_auth, rout_system,
  rout_omni_worker, rout_admin, rout_migrator;
GRANT CREATE ON SCHEMA public TO rout_owner;

-- Default privileges for objects rout_owner creates from now on:
-- nothing is granted automatically (deny-by-default; each migration
-- grants explicitly). The one default that must flip is function
-- EXECUTE: PostgreSQL grants it to PUBLIC, and with 603 SECURITY
-- DEFINER functions that default is the hole.
ALTER DEFAULT PRIVILEGES FOR ROLE rout_owner IN SCHEMA public
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- Audit append-only contract, applied when the tables exist (after
-- restore/replay; a fresh cluster skips this block and the cutover
-- checklist re-runs this file). UPDATE/DELETE/TRUNCATE is revoked
-- from every runtime/admin role — this contracts the known
-- expand-restant DELETE on security_audit_logs. Writing stays
-- possible only through the SECURITY DEFINER chain
-- (rout_audit_enqueue -> relay -> hash chain); rout_admin reads.
-- Honest limit: rout_owner can technically re-grant, so the real
-- guarantee is hash-chain + external checkpoint + WORM backup;
-- this layer is friction and detection, not a law of nature.
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['security_audit_logs', 'audit_outbox'] LOOP
    IF to_regclass('public.' || t) IS NOT NULL THEN
      EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
      EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', t);
      EXECUTE format(
        'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.%I '
        'FROM PUBLIC, rout_app, rout_auth, rout_system, rout_admin, rout_backup', t);
      EXECUTE format('GRANT SELECT ON TABLE public.%I TO rout_admin', t);
      -- RLS is deny-by-default with no policy (db/0127), so the grant
      -- alone would read zero rows. One explicit read policy for
      -- rout_admin; this is the known contract delta (+1 policy per
      -- audit table, FORCE RLS on) that the post-cutover parity run
      -- must show and nothing else (see ../README.md cutover order).
      EXECUTE format('DROP POLICY IF EXISTS rout_admin_read ON public.%I', t);
      EXECUTE format(
        'CREATE POLICY rout_admin_read ON public.%I FOR SELECT TO rout_admin USING (true)', t);
    END IF;
  END LOOP;
END $$;

-- Final assertion: refuse to report success if any role ended up
-- wider than the contract, if a password exists, if a runtime login
-- holds more than one capability, or if synchronous_commit was
-- pinned to a replica mode this single node does not have.
DO $$
DECLARE
  bad text;
BEGIN
  SELECT string_agg(rolname, ', ') INTO bad
  FROM pg_roles
  WHERE rolname IN ('rout_owner', 'rout_app', 'rout_auth', 'rout_system',
                    'rout_omni_worker', 'rout_admin', 'rout_migrator',
                    'rout_backup', 'rout_runtime_app', 'rout_runtime_auth',
                    'rout_runtime_system')
    AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication);
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION 'roles.sql: roles wider than contract: %', bad;
  END IF;
  SELECT string_agg(rolname, ', ') INTO bad
  FROM pg_authid
  WHERE rolname IN ('rout_migrator', 'rout_admin', 'rout_backup',
                    'rout_runtime_app', 'rout_runtime_auth', 'rout_runtime_system')
    AND rolpassword IS NOT NULL;
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION 'roles.sql: password exists for cert-only role: %', bad;
  END IF;
  SELECT string_agg(rolname, ', ') INTO bad
  FROM pg_roles
  WHERE rolname IN ('rout_owner', 'rout_admin') AND rolcanlogin;
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION 'roles.sql: must be NOLOGIN: %', bad;
  END IF;
  SELECT string_agg(m.rolname, ', ') INTO bad
  FROM pg_roles m
  WHERE m.rolname IN ('rout_runtime_app', 'rout_runtime_auth', 'rout_runtime_system')
    AND (SELECT count(*) FROM pg_auth_members am
         JOIN pg_roles g ON g.oid = am.roleid
         WHERE am.member = m.oid
           AND g.rolname IN ('rout_app', 'rout_auth', 'rout_system')) <> 1;
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION 'roles.sql: runtime login without exactly one capability: %', bad;
  END IF;
  SELECT string_agg(rolname, ', ') INTO bad
  FROM pg_roles
  WHERE rolname LIKE 'rout\_%'
    AND rolconfig @> ARRAY['synchronous_commit=remote_apply'];
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION 'roles.sql: remote_apply on a single node: %', bad;
  END IF;
END $$;
