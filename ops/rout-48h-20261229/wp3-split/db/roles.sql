-- WP3 DRAFT ONLY — never applied. Expand-and-contract role map. ROUT / Delplanche.
-- Gate: separate GO per phase; proven backup A+C before any production DDL.
-- Principles: NOBYPASSRLS + FORCE RLS everywhere, owner != runtime,
-- no role inherits another runtime role, admin has 0 vault-key table access.

-- Phase E1 (expand): create roles, grant nothing yet.
CREATE ROLE rout_owner      NOLOGIN NOBYPASSRLS;  -- owns objects, runs migrations only
CREATE ROLE rout_os         LOGIN   NOBYPASSRLS;  -- id/app runtime
CREATE ROLE rout_admin      LOGIN   NOBYPASSRLS;  -- admin runtime, own DB role
CREATE ROLE rout_connectors LOGIN   NOBYPASSRLS;  -- connector broker runtime
CREATE ROLE rout_mail       LOGIN   NOBYPASSRLS;
CREATE ROLE rout_post       LOGIN   NOBYPASSRLS;
CREATE ROLE rout_backup     LOGIN   NOBYPASSRLS;  -- pgBackRest/read-only dump role
REVOKE ALL ON DATABASE rout FROM PUBLIC;
-- No GRANT rout_x TO rout_y anywhere: cross-service access goes via API/IPC,
-- never via shared role membership. rout_backup gets SELECT via pg_read_all_data
-- ONLY if RLS-bypass risk is accepted in writing; default: per-table SELECT grants
-- + FORCE RLS policies written for rout_backup (read-all, write-none).

-- Phase E2 (expand): per table-class ownership (see PLAYBOOK matrix).
-- ALTER TABLE <t> OWNER TO rout_owner; ALTER TABLE <t> ENABLE ROW LEVEL SECURITY;
-- ALTER TABLE <t> FORCE ROW LEVEL SECURITY;
-- CREATE POLICY <t>_os ON <t> FOR ALL TO rout_os USING (<tenant predicate>) WITH CHECK (<same>);
-- Vault/key tables: policy TO rout_os only; rout_admin gets NO grant and NO policy
-- (absence = deny under FORCE RLS; verify with negative test as rout_admin).

-- Phase C1 (contract, after dual-run proof): revoke legacy rout_app,
-- drop shared BETTER_AUTH_SECRET fallback path, rotate per-role passwords
-- via Key-Broker (never agent RAM), then DROP ROLE rout_app.
-- Rollback at every phase = re-grant previous role + revert connection string;
-- no data migration in E1/E2, so rollback is config-only until C1.
