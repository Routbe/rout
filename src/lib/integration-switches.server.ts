/**
 * Admin-only integration-killswitch management (ADR-000 admin zone).
 * The neutral read path for connector/public code is
 * src/contracts/integration-switches-read.server.ts; listing, setting
 * and cache-flushing switches requires the manage_integrations admin
 * permission, re-checked in the database (db/0240).
 */
import { sql } from "@/lib/neon";
import type { SwitchMode } from "@/contracts/integration-switches";

type Row = Record<string, unknown>;

export async function listSwitches() {
  // Admin-only in the database as well (manage_integrations, db/0240).
  const rows = (await sql`
    select provider, mode, note, updated_at, updated_by_email, links from public.rout_integration_switches_admin_list()`) as Row[];
  const counts = (await sql`select provider, count(*)::int as n from public.user_integrations group by provider`) as Row[];
  return {
    switches: rows.map((r) => ({
      provider: String(r["provider"]),
      mode: String(r["mode"]) as SwitchMode,
      note: (r["note"] as string | null) ?? null,
      updatedAt: r["updated_at"] ? String(r["updated_at"]) : null,
      updatedBy: (r["updated_by_email"] as string | null) ?? null,
    })),
    linkCounts: Object.fromEntries(counts.map((r) => [String(r["provider"]), Number(r["n"])])) as Record<string, number>,
  };
}

export async function setSwitch(opts: { adminId: string; provider: string; mode: SwitchMode; note: string | null }) {
  // The database records the signed-in admin as author and re-checks the permission (db/0240).
  await sql`select public.rout_integration_switch_set(${opts.provider}, ${opts.mode}, ${opts.note})`;
  const { writeAudit } = await import("@/contracts/admin-assert.server");
  await writeAudit({ adminId: opts.adminId, action: "integration_switch", targetLabel: `${opts.provider}=${opts.mode}`, notes: opts.note });
}

/** Clears cached status so the next profile view fetches fresh data. */
export async function flushCache(opts: { adminId: string; provider: string }) {
  await sql`update public.user_integrations set status_json = null, status_at = null where provider = ${opts.provider}`;
  if (opts.provider === "spotify") {
    await sql`delete from public.user_music_status`.catch(() => undefined);
  }
  const { writeAudit } = await import("@/contracts/admin-assert.server");
  await writeAudit({ adminId: opts.adminId, action: "integration_cache_flush", targetLabel: opts.provider });
}
