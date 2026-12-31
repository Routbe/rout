import postgres from "postgres";
import { selfhostConfigIssues, selfhostHealthValid } from "../src/lib/selfhost-policy";
import { CODE_SCHEMA_LEVEL } from "../src/lib/schema-version";
import { databaseTlsOptions } from "@/shared/platform/db-tls";

export type RoleFacts = {
  login: string; active: string; superuser: boolean; bypass: boolean;
  owns_tables: boolean; owner_membership: boolean; tls: boolean;
  /** Capability roles the login is a member of (db/0309 split). */
  memberships?: string[];
};
export function safeRuntimeRole(row: RoleFacts, clientTlsVerified = false): boolean {
  // pg_stat_ssl is the backend's view: behind the Neon pooler TLS is
  // terminated at the pooler and the backend leg is plain, so row.tls
  // is false even though this client connected verify-full (gen14:
  // verify_full_ok, tls=false, database_role_or_tls_unsafe). The
  // client-side verify-full/CA handshake is the TLS proof then; the
  // backend flag is only required when the client did not verify.
  if (row.superuser || row.bypass || row.owns_tables || row.owner_membership || (!row.tls && !clientTlsVerified)) return false;
  // Legacy single login: the session itself is rout_app.
  if (row.login === "rout_app" && row.active === "rout_app") return true;
  // Per-role login (P1a): member of exactly rout_app, so no batch on this
  // connection can SET ROLE sideways to rout_auth/rout_system.
  const memberships = row.memberships ?? [];
  return row.active === row.login && memberships.length === 1 && memberships[0] === "rout_app";
}

/** Fixed error codes only: never print connection strings, credentials or driver errors. */
export async function verifySelfhost(env: Record<string, string | undefined>, configOnly = false): Promise<string[]> {
  const issues = selfhostConfigIssues(env);
  if (issues.length) return issues;
  // Verification is stricter than the runtime gate: without a configured
  // internal CA it still demands verify-full against the public roots, and
  // with DATABASE_TLS_CA_PEM it verifies against that CA (plus mTLS when
  // configured). A partial or invalid DATABASE_TLS_* setting is an issue
  // code, never a reason to connect more weakly.
  let ssl: ReturnType<typeof databaseTlsOptions>;
  try {
    const resolved = databaseTlsOptions(env, env["DATABASE_URL"] ?? "");
    ssl = resolved === "require" ? "verify-full" : resolved;
  } catch (error) {
    const code = error instanceof Error ? error.message.match(/^database_tls_[a-z_]+/)?.[0] : undefined;
    return [...issues, code ?? "database_tls_config_invalid"];
  }
  const db = postgres(env["DATABASE_URL"] ?? "", { ssl, max: 1, connect_timeout: 10, idle_timeout: 1, onnotice: () => {} });
  try {
    const rows = await db<RoleFacts[]>`
      select session_user::text as login, current_user::text as active,
        r.rolsuper as superuser, r.rolbypassrls as bypass,
        exists(select 1 from pg_class c join pg_namespace n on n.oid=c.relnamespace
          where n.nspname in ('public','neon_auth','vault_enclave') and c.relkind in ('r','p')
            and pg_has_role(session_user,c.relowner,'MEMBER')) as owns_tables,
        exists(select 1 from pg_roles p where p.rolname <> session_user
          and (p.rolsuper or p.rolbypassrls or exists(select 1 from pg_class c
            join pg_namespace n on n.oid=c.relnamespace where c.relowner=p.oid
              and n.nspname in ('public','neon_auth','vault_enclave')))
          and pg_has_role(session_user,p.oid,'MEMBER')) as owner_membership,
        coalesce((select ssl from pg_stat_ssl where pid=pg_backend_pid()),false) as tls,
        coalesce((select array_agg(g.rolname order by g.rolname) from pg_auth_members m
          join pg_roles g on g.oid = m.roleid
          where m.member = (select oid from pg_roles where rolname = session_user)
            and g.rolname in ('rout_app','rout_auth','rout_system')), '{}') as memberships
        from pg_roles r where r.rolname=current_user`;
    const row = rows[0];
    // ssl here is always verify-full or a CA object (see above), so
    // reaching this query proves client-side TLS verification.
    if (!row || !safeRuntimeRole(row, true)) issues.push("database_role_or_tls_unsafe");
  } catch { issues.push("database_verification_failed"); }
  finally { await db.end({ timeout: 2 }); }
  if (!configOnly) {
    try {
      // Standard fetch verifies the public HTTPS certificate; redirects fail closed.
      const response = await fetch(new URL("/api/public/health", env["PUBLIC_ORIGIN"]), {
        redirect: "manual", signal: AbortSignal.timeout(15_000), cache: "no-store",
      });
      const body: unknown = await response.json();
      if (!selfhostHealthValid(response.status, body, CODE_SCHEMA_LEVEL)) issues.push("health_failed");
    } catch { issues.push("https_health_failed"); }
  }
  return issues;
}

if ((import.meta as ImportMeta & { main?: boolean }).main) {
  const issues = await verifySelfhost(process.env, process.argv.includes("--config-only"));
  for (const issue of issues) console.error(issue);
  if (!issues.length) console.log("selfhost_verified");
  process.exitCode = issues.length ? 1 : 0;
}