// @vitest-environment node
/**
 * db/0325 S1 read-only, domein geld/booking: betalings-/credential-reads
 * weigeren een gewone sessie, werken context-loos/admin; referral-counts
 * zijn self-bound; publieke booking/treasury/pricing blijft publiek.
 * Neon wordt niet geraakt.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const MEMBER = "00000000-0000-4000-8000-0000000000e1";
const ADMIN = "00000000-0000-4000-8000-0000000000e2";
const OTHER = "00000000-0000-4000-8000-0000000000e3";
const GUARD = /system or admin only|caller mismatch/;

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0325@example.test'), ('${ADMIN}', 'admin-0325@example.test'),
      ('${OTHER}', 'other-0325@example.test')
    on conflict (id) do nothing;
    insert into public.user_roles (user_id, role) values ('${ADMIN}', 'admin')
    on conflict do nothing;`);
}, 300_000);
afterAll(async () => { await db?.close(); });

async function asApp<T>(caller: string | null, fn: () => Promise<T>): Promise<T> {
  await db.exec("begin; set local role rout_app;");
  try {
    if (caller) await db.query("select set_config('rout.current_user_id', $1, true)", [caller]);
    return await fn();
  } finally {
    await db.exec("rollback;");
  }
}
const q = async (sql: string, params: unknown[] = []) =>
  (await db.query(sql, params)).rows as Array<Record<string, unknown>>;

const SYS_CALLS = [
  "select * from public.rout_booking_due_calendars(1)",
  `select public.rout_booking_stale_hosts('${OTHER}'::uuid, interval '5 minutes')`,
  `select * from public.rout_psp_tip_credential('${OTHER}'::uuid, 'stripe')`,
  "select * from public.rout_ws_psp_tip_credential('slug', 'stripe')",
  "select * from public.rout_support_pending('ogm', 'ref')",
  "select public.rout_vp_find('ref', null)",
  `select public.rout_vp_get('${OTHER}'::uuid)`,
  "select public.rout_vp_paid_sequence(now())",
  `select * from public.rout_vp_request_for_wallet('${OTHER}'::uuid)`,
  "select public.rout_vp_sepa_candidates(100)",
  `select public.rout_workspace_owner_pro_for_life('${OTHER}'::uuid)`,
];

describe("db/0325 S1 geld/booking", () => {
  it("a signed-in non-admin cannot read payment/credential system data", async () => {
    for (const sql of SYS_CALLS) {
      await asApp(MEMBER, async () => {
        await expect(db.query(sql), sql).rejects.toThrow(GUARD);
      });
    }
  });

  it("system and admin keep working", async () => {
    for (const caller of [null, ADMIN]) {
      for (const sql of SYS_CALLS) {
        await asApp(caller, async () => { await q(sql); });
      }
    }
  });

  it("referral counts are self/admin/system only", async () => {
    await asApp(MEMBER, async () => {
      await q(`select * from public.rout_referral_counts('${MEMBER}'::uuid)`);
    });
    await asApp(MEMBER, async () => {
      await expect(db.query(`select * from public.rout_referral_counts('${OTHER}'::uuid)`))
        .rejects.toThrow(GUARD);
    });
  });

  it("public booking/treasury/pricing reads stay public for a session", async () => {
    await asApp(MEMBER, async () => {
      await q("select public.rout_pricing_get()");
      await q("select * from public.rout_public_treasury_summary()");
      await q("select * from public.rout_public_treasury_ledger(1)");
      await q("select public.rout_poll_tally('poll')");
      await q(`select public.rout_booking_event_host_keys('${OTHER}'::uuid)`);
    });
  });

  it("support-norm helper has no rout_app EXECUTE (internal only)", async () => {
    const rows = await q(
      "select has_function_privilege('rout_app', 'public.rout_ws_support_norm(text)', 'execute') as app");
    expect(rows[0]!["app"]).toBe(false);
  });

  it("booking ledger keeps its caller binding marker", async () => {
    const rows = await q(`
      select pg_get_functiondef(p.oid) as def from pg_proc p
        join pg_namespace s on s.oid = p.pronamespace
       where s.nspname = 'public' and p.proname = 'rout_booking_ledger_entries'`);
    expect(rows).toHaveLength(1);
    expect(String(rows[0]!["def"])).toContain("rout_booking_ledger_caller");
  });
});
