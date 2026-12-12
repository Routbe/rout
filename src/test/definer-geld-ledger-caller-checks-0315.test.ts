// @vitest-environment node
/**
 * db/0315 on an offline replay of db/: geld/ledger (klasse H).
 * Guarded definers refuse a signed-in non-admin/non-owner context and keep
 * working without context (system) and for an admin. Functions that were
 * already caller/token/public bound keep their binding marker in the body.
 * Neon is not touched.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const MEMBER = "00000000-0000-4000-8000-0000000000e1";
const ADMIN = "00000000-0000-4000-8000-0000000000e2";
const GUARDED: Array<[string, string]> = [
  ["rout_entitlement_grant_early_verified", "select public.rout_entitlement_grant_early_verified('00000000-0000-4000-8000-0000000000ff'::uuid)"],
  ["rout_gift_card_mark_delivered", "select public.rout_gift_card_mark_delivered('00000000-0000-4000-8000-0000000000ff'::uuid, 'x@example.test')"],
  ["rout_referral_claim", "select public.rout_referral_claim('00000000-0000-4000-8000-0000000000ff'::uuid, '00000000-0000-4000-8000-0000000000ff'::uuid)"],
  ["rout_referral_mark_verified", "select public.rout_referral_mark_verified('00000000-0000-4000-8000-0000000000ff'::uuid)"],
  ["rout_sepa_review_queue", "select public.rout_sepa_review_queue('00000000-0000-4000-8000-0000000000ff'::uuid, '00000000-0000-4000-8000-0000000000ff'::uuid, 'x@example.test', 'x@example.test', 1, 1, 'x@example.test', 'x@example.test', 1, 'x@example.test')"],
  ["rout_vp_claim_paid", "select public.rout_vp_claim_paid('00000000-0000-4000-8000-0000000000ff'::uuid, 'x@example.test')"],
  ["rout_vp_end_donation", "select public.rout_vp_end_donation('00000000-0000-4000-8000-0000000000ff'::uuid)"],
  ["rout_vp_mark", "select public.rout_vp_mark('00000000-0000-4000-8000-0000000000ff'::uuid, 'x@example.test', 'x@example.test')"],
];
const ALREADY_BOUND: Array<[string, string]> = [
  ["public.claim_referral", "auth.uid()"],
  ["public.rout_booking_confirm_paid", "stripe_checkout_session_id"],
  ["public.rout_vp_request_complete", "r.state = p_state"],
];

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0315@example.test'), ('${ADMIN}', 'admin-0315@example.test')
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

const GUARD = /system or admin only|caller mismatch/;

describe("db/0315 geld/ledger (klasse H) caller-checks", () => {
  it("a signed-in non-admin/non-owner is refused by every guarded definer", async () => {
    for (const [name, sql] of GUARDED) {
      await asApp(MEMBER, async () => {
        await expect(db.query(sql), name).rejects.toThrow(GUARD);
      });
    }
  });

  it("system (no context) and admin are not refused by the guard", async () => {
    for (const caller of [null, ADMIN]) {
      for (const [name, sql] of GUARDED) {
        await asApp(caller, async () => {
          const err = await db.query(sql).then(() => null, (e: Error) => e);
          expect(err?.message ?? "", `${name} as ${caller ?? "system"}`).not.toMatch(GUARD);
        });
      }
    }
  });

  it("already-bound definers keep their binding marker and stay SECURITY DEFINER", async () => {
    for (const [sig, marker] of ALREADY_BOUND) {
      const rows = (await db.query(
        `select p.prosecdef as definer, pg_get_functiondef(p.oid) as def
           from pg_proc p join pg_namespace n on n.oid = p.pronamespace
          where n.nspname || '.' || p.proname = $1`, [sig],
      )).rows as Array<{ definer: boolean; def: string }>;
      expect(rows.length, sig).toBeGreaterThan(0);
      expect(rows[0]!.definer, sig).toBe(true);
      expect(rows[0]!.def, sig).toContain(marker);
    }
  });
});
