/**
 * Role-separation probes for a vanilla PostgreSQL replay (Fase 5, P1a).
 *
 * One definition, two runners: the offline PGlite test
 * (src/test/pg18-role-split-replay.test.ts) and the real-PostgreSQL-18
 * integration runner (scripts/pg18/replay-and-probe.ts, CI workflow
 * pg18-integration.yml). Every probe runs inside a transaction that first
 * steps to the named capability role, exactly like src/lib/neon.ts does
 * with ROUT_DB_ROLE_SPLIT=1. `expect: "42501"` means PostgreSQL must refuse
 * with insufficient_privilege; anything else is a finding.
 *
 * Domains: auth (neon_auth / Better Auth), profile (public.users + RLS),
 * OAuth (signing keys), agent tokens (PAT/MCP surface until #62 lands:
 * agent sandboxes + omni ingest tokens), audit (hash chain), cron
 * (maintenance definers), escalation (DDL/GRANT/role stepping).
 */
export type Probe = {
  domain: string;
  role: "rout_app" | "rout_auth" | "rout_system";
  sql: string;
  expect: "ok" | "42501";
  note: string;
};

export const ROLE_PROBES: Probe[] = [
  // auth: rout_auth owns Better Auth's tables and nothing else.
  { domain: "auth", role: "rout_auth", sql: `select count(*)::int as n from neon_auth."user"`, expect: "ok", note: "Better Auth user table readable as rout_auth" },
  { domain: "auth", role: "rout_auth", sql: `select count(*)::int as n from neon_auth."session"`, expect: "ok", note: "Better Auth session table readable as rout_auth" },
  { domain: "auth", role: "rout_auth", sql: `select count(*)::int as n from public.users`, expect: "42501", note: "rout_auth must not read profile rows directly" },
  { domain: "auth", role: "rout_auth", sql: `select count(*)::int as n from public.oauth_signing_keys`, expect: "42501", note: "rout_auth must not read OAuth signing keys" },
  { domain: "auth", role: "rout_auth", sql: `select public.rout_audit_write('probe','x',null,null,null,'{}'::jsonb)`, expect: "42501", note: "rout_auth has no definer EXECUTE" },
  // profile: rout_app reads users under RLS (no context = no rows, not an error).
  { domain: "profile", role: "rout_app", sql: `select count(*)::int as n from public.users`, expect: "ok", note: "rout_app profile read path (RLS-scoped)" },
  { domain: "profile", role: "rout_system", sql: `select count(*)::int as n from public.users`, expect: "42501", note: "rout_system has no direct table access" },
  // OAuth: signing keys only through the system definer, never as a table.
  { domain: "oauth", role: "rout_app", sql: `select count(*)::int as n from public.oauth_signing_keys`, expect: "42501", note: "signing-key table closed for rout_app" },
  { domain: "oauth", role: "rout_system", sql: `select count(*)::int as n from public.oauth_signing_keys`, expect: "42501", note: "signing-key table closed even for rout_system (definer only)" },
  { domain: "oauth", role: "rout_system", sql: `select * from public.rout_oauth_signing_keys_list()`, expect: "ok", note: "system definer lists signing keys" },
  // agent tokens (PAT/MCP): token tables are not bulk-readable by auth/system.
  { domain: "agent-tokens", role: "rout_auth", sql: `select count(*)::int as n from public.omni_ingest_tokens`, expect: "42501", note: "ingest tokens closed for rout_auth" },
  { domain: "agent-tokens", role: "rout_system", sql: `select count(*)::int as n from public.omni_ingest_tokens`, expect: "42501", note: "ingest tokens closed for rout_system" },
  // audit: hash chain is append-through-definer only.
  { domain: "audit", role: "rout_app", sql: `delete from public.security_audit_logs returning id`, expect: "42501", note: "audit log not readable/deletable-returning by rout_app (plain DELETE privilege exists; RLS purge policy filters every row — revoke in a 0327 contract)" },
  { domain: "audit", role: "rout_system", sql: `select count(*)::int as n from public.security_audit_logs`, expect: "42501", note: "audit log not readable by rout_system" },
  { domain: "audit", role: "rout_auth", sql: `delete from public.security_audit_logs`, expect: "42501", note: "audit log not deletable by rout_auth" },
  // cron: maintenance definers run context-less (system path), not as auth.
  { domain: "cron", role: "rout_app", sql: `select public.rout_altcha_purge()`, expect: "ok", note: "cron purge definer runs on the system path" },
  { domain: "cron", role: "rout_auth", sql: `select public.rout_altcha_purge()`, expect: "42501", note: "cron definers closed for rout_auth" },
  // escalation: no DDL, no RLS tampering, no GRANT from a capability role.
  { domain: "escalation", role: "rout_app", sql: `create table public.rout_probe_evil (x int)`, expect: "42501", note: "no CREATE in public for rout_app" },
  { domain: "escalation", role: "rout_app", sql: `alter table public.users disable row level security`, expect: "42501", note: "rout_app cannot disable RLS" },
  { domain: "escalation", role: "rout_auth", sql: `create table public.rout_probe_evil (x int)`, expect: "42501", note: "no CREATE in public for rout_auth" },
  { domain: "escalation", role: "rout_system", sql: `create table public.rout_probe_evil (x int)`, expect: "42501", note: "no CREATE in public for rout_system" },
];

/** SQLSTATE of a caught driver error, across PGlite and postgres.js shapes. */
export function sqlstate(error: unknown): string | undefined {
  const code = (error as { code?: unknown })?.code;
  return typeof code === "string" ? code : undefined;
}
