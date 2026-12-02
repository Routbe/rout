import postgres from "postgres";
import { selfhostConfigIssues } from "../src/lib/selfhost-policy";
import { CODE_SCHEMA_LEVEL } from "../src/lib/schema-version";

export type RoleFacts = {
  login: string; active: string; superuser: boolean; bypass: boolean;
  owns_tables: boolean; owner_membership: boolean; tls: boolean;
};
export function safeRuntimeRole(row: RoleFacts): boolean {
  return row.login === "rout_app" && row.active === "rout_app" && !row.superuser &&
    !row.bypass && !row.owns_tables && !row.owner_membership && row.tls;
}

/** Fixed error codes only: never print connection strings, credentials or driver errors. */
export async function verifySelfhost(env: Record<string, string | undefined>, configOnly = false): Promise<string[]> {
  const issues = selfhostConfigIssues(env);
  if (issues.length) return issues;
  const db = postgres(env["DATABASE_URL"] ?? "", { ssl: "verify-full", max: 1, connect_timeout: 10, idle_timeout: 1, onnotice: () => {} });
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
        coalesce((select ssl from pg_stat_ssl where pid=pg_backend_pid()),false) as tls
        from pg_roles r where r.rolname=current_user`;
    const row = rows[0];
    if (!row || !safeRuntimeRole(row)) issues.push("database_role_or_tls_unsafe");
  } catch { issues.push("database_verification_failed"); }
  finally { await db.end({ timeout: 2 }); }
  if (!configOnly) {
    try {
      // Standard fetch verifies the public HTTPS certificate; redirects fail closed.
      const response = await fetch(new URL("/api/public/health", env["PUBLIC_ORIGIN"]), {
        redirect: "manual", signal: AbortSignal.timeout(15_000), cache: "no-store",
      });
      const body = await response.json() as { status?: unknown; schema?: unknown };
      if (response.status !== 200 || body.status !== "operational" || body.schema !== CODE_SCHEMA_LEVEL) issues.push("health_failed");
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