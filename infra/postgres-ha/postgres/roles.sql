-- Cluster bootstrap for the PostgreSQL 18 HA cluster (Fase 5).
--
-- Run ONCE as superuser against database "rout" on a FRESH cluster,
-- before restore/replay. This is not a migration and must never run
-- against Neon/production: it creates the Fase 5 roles that do not exist
-- there yet (rout_migrator, rout_admin) and pins the capability model
-- that db/0309 already defines (rout_app / rout_auth / rout_system are
-- NOLOGIN capability roles, reached through per-role logins).
--
-- Deny-by-default contract:
--   * rout_migrator  LOGIN, sole DDL role, owns schema objects.
--   * rout_admin     LOGIN, own client certificate, no DDL, no
--                    UPDATE/DELETE (audit append-only), NOBYPASSRLS.
--   * rout_app/auth/system  NOLOGIN capability roles. Logins
--                    rout_runtime_app/auth/system are INHERIT FALSE and
--                    members of exactly one capability role, so SET ROLE
--                    sideways to another capability fails with 42501.
--   * rout_system gets no direct table rights by default: definer only.
--   * replicator     REPLICATION only. rout_rewind: pg_rewind only.
--   * No passwords: PASSWORD NULL everywhere, cert auth only
--     (hostssl ... clientcert=verify-full, CN = role name).
--   * Existing tables are NOT re-granted here. Their grants travel with
--     the dump/replay; widening them from bootstrap would undo the
--     fine-grained definer lockdown. rout_admin grants on existing
--     tables are a separate reviewed contract step.
-- Idempotent: safe to re-run on the HA cluster.
\set ON_ERROR_STOP on

DO $$
DECLARE
  r text;
BEGIN
  -- Capability roles (NOLOGIN) and the omni-worker capability.
  FOREACH r IN ARRAY ARRAY['rout_app', 'rout_auth', 'rout_system', 'rout_omni_worker'] LOOP
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION', r);
    END IF;
  END LOOP;
  -- Login roles. rout_migrator and rout_admin are Fase 5 additions;
  -- the runtime logins mirror docs/SELFHOST-PG18-CUTOVER.md.
  FOREACH r IN ARRAY ARRAY['rout_migrator', 'rout_admin', 'rout_runtime_app',
                           'rout_runtime_auth', 'rout_runtime_system', 'rout_rewind'] LOOP
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION', r);
    END IF;
  END LOOP;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'replicator') THEN
    CREATE ROLE replicator LOGIN REPLICATION NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
END $$;

-- Pin attributes even if a role pre-existed with wider rights. LOGIN is
-- deliberately not forced on the capability roles: if one is still a
-- login somewhere, the per-role login rolls out first and NOLOGIN is
-- the contract step after it (see ../README.md).
ALTER ROLE rout_app NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_auth NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_system NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_omni_worker NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_migrator LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_admin LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_rewind LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE replicator LOGIN REPLICATION NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;

-- Cert auth only: no password may exist for any of these roles, so a
-- leaked password hash or a scram fallback can never authenticate them.
ALTER ROLE rout_migrator PASSWORD NULL;
ALTER ROLE rout_admin PASSWORD NULL;
ALTER ROLE rout_runtime_app PASSWORD NULL;
ALTER ROLE rout_runtime_auth PASSWORD NULL;
ALTER ROLE rout_runtime_system PASSWORD NULL;
ALTER ROLE rout_rewind PASSWORD NULL;
ALTER ROLE replicator PASSWORD NULL;

-- Per-role logins: INHERIT FALSE, member of exactly one capability
-- role. SET ROLE is checked against session_user membership, so one
-- login per role is what makes the sideways step impossible.
ALTER ROLE rout_runtime_app LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_runtime_auth LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE rout_runtime_system LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
GRANT rout_app TO rout_runtime_app;
GRANT rout_auth TO rout_runtime_auth;
GRANT rout_system TO rout_runtime_system;
-- Nobody else inherits a capability role. In particular rout_admin and
-- rout_migrator are not members of rout_app/rout_system: admin and DDL
-- must never silently gain the app/system definer surface.
REVOKE rout_app FROM rout_admin, rout_migrator, rout_runtime_auth, rout_runtime_system;
REVOKE rout_auth FROM rout_admin, rout_migrator, rout_runtime_app, rout_runtime_system;
REVOKE rout_system FROM rout_admin, rout_migrator, rout_runtime_app, rout_runtime_auth;

-- Connection limits: a compromised or looping client cannot exhaust
-- the cluster. PgBouncer pools (2 nodes) stay well under the app cap.
ALTER ROLE rout_migrator CONNECTION LIMIT 5;
ALTER ROLE rout_admin CONNECTION LIMIT 10;
ALTER ROLE rout_runtime_app CONNECTION LIMIT 60;
ALTER ROLE rout_runtime_auth CONNECTION LIMIT 20;
ALTER ROLE rout_runtime_system CONNECTION LIMIT 20;
ALTER ROLE replicator CONNECTION LIMIT 10;
ALTER ROLE rout_rewind CONNECTION LIMIT 5;

-- Gate G9 strict: every login role defaults to remote_apply, so the
-- commit-ack guarantee does not depend on a single cluster parameter
-- surviving a config render. synchronous_commit is a user-settable
-- GUC in PostgreSQL and cannot be locked per role; a session could
-- still SET it weaker, which is why app/worker code must never set
-- it (verified by code search, see ../README.md) and why this
-- default plus the Patroni parameter are defence in depth, not a
-- claim that override is impossible.
ALTER ROLE rout_migrator SET synchronous_commit = 'remote_apply';
ALTER ROLE rout_admin SET synchronous_commit = 'remote_apply';
ALTER ROLE rout_runtime_app SET synchronous_commit = 'remote_apply';
ALTER ROLE rout_runtime_auth SET synchronous_commit = 'remote_apply';
ALTER ROLE rout_runtime_system SET synchronous_commit = 'remote_apply';
ALTER ROLE rout_omni_worker SET synchronous_commit = 'remote_apply';

-- Session guardrails. statement_timeout is set only where a runaway
-- query is never legitimate (admin/migrator); the app keeps its own
-- budgets in code.
ALTER ROLE rout_admin SET statement_timeout = '30s';
ALTER ROLE rout_admin SET lock_timeout = '5s';
ALTER ROLE rout_admin SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE rout_admin SET search_path = public, pg_catalog;
ALTER ROLE rout_migrator SET lock_timeout = '10s';
ALTER ROLE rout_migrator SET idle_in_transaction_session_timeout = '300s';
ALTER ROLE rout_migrator SET search_path = public, pg_catalog;
ALTER ROLE rout_runtime_system SET statement_timeout = '120s';
ALTER ROLE rout_runtime_system SET idle_in_transaction_session_timeout = '60s';

-- Database and schema: PUBLIC gets nothing. Only rout_migrator may
-- create objects in public; everyone else gets USAGE and must go
-- through grants or definers.
REVOKE ALL ON DATABASE rout FROM PUBLIC;
GRANT CONNECT ON DATABASE rout TO rout_migrator, rout_admin,
  rout_runtime_app, rout_runtime_auth, rout_runtime_system, rout_rewind;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO rout_app, rout_auth, rout_system,
  rout_omni_worker, rout_admin, rout_migrator;
GRANT CREATE ON SCHEMA public TO rout_migrator;

-- Default privileges for objects rout_migrator creates from now on.
-- App: full DML (RLS still scopes rows). Admin: read + append only, so
-- UPDATE/DELETE on a new table is denied until a reviewed grant says
-- otherwise. System/auth/worker: nothing direct. Functions: no EXECUTE
-- for PUBLIC — with hundreds of SECURITY DEFINER functions, the
-- PostgreSQL default of EXECUTE-to-PUBLIC is the hole this closes;
-- every definer migration states its grants explicitly.
ALTER DEFAULT PRIVILEGES FOR ROLE rout_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO rout_app;
ALTER DEFAULT PRIVILEGES FOR ROLE rout_migrator IN SCHEMA public
  GRANT SELECT, INSERT ON TABLES TO rout_admin;
ALTER DEFAULT PRIVILEGES FOR ROLE rout_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO rout_app;
ALTER DEFAULT PRIVILEGES FOR ROLE rout_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO rout_admin;
ALTER DEFAULT PRIVILEGES FOR ROLE rout_migrator IN SCHEMA public
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- pg_rewind without superuser: exactly the file-inspection functions
-- Patroni's rewind user needs, nothing else.
DO $$
DECLARE
  f record;
BEGIN
  FOR f IN
    SELECT p.oid::regprocedure AS sig
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'pg_catalog'
      AND p.proname IN ('pg_ls_dir', 'pg_stat_file', 'pg_read_binary_file', 'pg_read_file')
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO rout_rewind', f.sig);
  END LOOP;
END $$;

-- Final assertion: the bootstrap refuses to report success if any of
-- these roles ended up wider than the contract.
DO $$
DECLARE
  bad text;
BEGIN
  SELECT string_agg(rolname, ', ') INTO bad
  FROM pg_roles
  WHERE rolname IN ('rout_migrator', 'rout_admin', 'rout_app', 'rout_auth',
                    'rout_system', 'rout_omni_worker', 'rout_runtime_app',
                    'rout_runtime_auth', 'rout_runtime_system', 'rout_rewind')
    AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication);
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION 'roles.sql: roles wider than contract: %', bad;
  END IF;
  SELECT string_agg(rolname, ', ') INTO bad
  FROM pg_authid
  WHERE rolname IN ('rout_migrator', 'rout_admin', 'rout_runtime_app',
                    'rout_runtime_auth', 'rout_runtime_system', 'rout_rewind', 'replicator')
    AND rolpassword IS NOT NULL;
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION 'roles.sql: password exists for cert-only role: %', bad;
  END IF;
  SELECT string_agg(rolname, ', ') INTO bad
  FROM pg_roles
  WHERE rolname IN ('rout_migrator', 'rout_admin', 'rout_runtime_app',
                    'rout_runtime_auth', 'rout_runtime_system',
                    'rout_omni_worker')
    AND NOT (rolconfig @> ARRAY['synchronous_commit=remote_apply']);
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION 'roles.sql: synchronous_commit default is geen remote_apply voor: %', bad;
  END IF;
END $$;
