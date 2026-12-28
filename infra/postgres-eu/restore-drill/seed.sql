-- Synthetic source schema for the CI restore drill. No production
-- data, no production schema copy: two tables that carry the exact
-- contracts the drill must prove after restore --
--   users_synth:        FORCE RLS, per-subject policy (GUC-bound)
--   security_audit_logs: INSERT-only for the app capability,
--                        admin read-only (roles.sql audit contract)
-- Run after roles.sql on a fresh cluster; ownership is handed to
-- rout_owner so FORCE RLS binds the owner too. roles.sql is
-- re-run after this file so its audit
-- block (revoke UPDATE/DELETE/TRUNCATE, admin read policy) applies.
\set ON_ERROR_STOP on

CREATE TABLE public.users_synth (
  id uuid PRIMARY KEY,
  subject_id text NOT NULL,
  handle text NOT NULL
);
INSERT INTO public.users_synth VALUES
  ('00000000-0000-4000-8000-000000000001', 'owner-a', 'alpha'),
  ('00000000-0000-4000-8000-000000000002', 'owner-b', 'beta');
ALTER TABLE public.users_synth ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.users_synth FORCE ROW LEVEL SECURITY;
CREATE POLICY users_synth_subject ON public.users_synth
  TO rout_app
  USING (subject_id = current_setting('app.subject_id', true))
  WITH CHECK (subject_id = current_setting('app.subject_id', true));
GRANT SELECT, INSERT, UPDATE ON public.users_synth TO rout_app;

CREATE TABLE public.security_audit_logs (
  id bigint PRIMARY KEY,
  current_hash text NOT NULL
);
INSERT INTO public.security_audit_logs VALUES (1, 'head-hash-synthetic');
-- INSERT-only for the app: no SELECT/UPDATE/DELETE grant at all.
-- The INSERT policy is the drill's stand-in for production's
-- SECURITY DEFINER audit chain; without it FORCE RLS (applied by
-- roles.sql) would deny the insert itself.
GRANT INSERT ON public.security_audit_logs TO rout_app;
ALTER TABLE public.security_audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_audit_logs FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_insert_only ON public.security_audit_logs
  FOR INSERT TO rout_app WITH CHECK (true);

CREATE TABLE public.schema_migrations (
  filename text PRIMARY KEY,
  checksum text NOT NULL
);
INSERT INTO public.schema_migrations VALUES ('0338_synthetic.sql', 'synthetic-checksum');

-- roles.sql grants rout_owner CREATE on public but not USAGE;
-- the owner needs USAGE to reach its own tables under FORCE RLS.
GRANT USAGE ON SCHEMA public TO rout_owner;
ALTER TABLE public.users_synth OWNER TO rout_owner;
ALTER TABLE public.security_audit_logs OWNER TO rout_owner;
ALTER TABLE public.schema_migrations OWNER TO rout_owner;
