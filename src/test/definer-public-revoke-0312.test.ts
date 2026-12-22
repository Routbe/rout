// @vitest-environment node
/**
 * db/0312 on an offline replay of db/: no SECURITY DEFINER function in
 * public/vault_enclave keeps PUBLIC EXECUTE (proacl null counts as the
 * built-in PUBLIC default), rout_app keeps exactly the access it had, and an
 * arbitrary role can execute none of the sampled entry points. Neon is not
 * touched.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const SELF = "00000000-0000-4000-8000-0000000000d1";
// One sample per inventory class (docs/security/definer-inventory.md):
// money, token-bound, read-only, workspace, vault, policy helper, merge.
const SAMPLES = [
  "public.wallet_credit(uuid, integer, text, text, text)",
  "public.rout_promo_lookup(text)",
  "public.rout_public_workspace(text)",
  "public.rout_caller_is_admin()",
  "vault_enclave.store_opaque_token(text, bytea)",
  "public.execute_account_merge(text, text, text, text)",
];

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec("create role rout_check_other_0312 nologin");
  await db.exec(`insert into public.users (id, email) values ('${SELF}', 'self-0312@example.test')
                 on conflict (id) do nothing;`);
}, 300_000);
afterAll(async () => { await db?.close(); });

describe("db/0312 PUBLIC execute revoke", () => {
  it("no definer in public/vault_enclave is executable by PUBLIC anymore", async () => {
    const r = (await db.query<{ n: number; total: number }>(`
      select count(*) filter (where p.proacl is null
               or exists (select 1 from aclexplode(p.proacl) a
                           where a.grantee = 0 and a.privilege_type = 'EXECUTE'))::int as n,
             count(*)::int as total
        from pg_proc p join pg_namespace ns on ns.oid = p.pronamespace
       where p.prosecdef and ns.nspname in ('public', 'vault_enclave')`)).rows[0]!;
    // 560 at 0312; +5 agent-lane phase 1 (0314), +7 phase 2 (0319), +7 phase 3 (0320),
    // +4 PAT/kill-switch (0322), +1 JAR jti-claim (0327), +2 session binding (0331),
    // +3 FAPI G6/G8 code issue/consume v3 + refresh rotate v4 (0332),
    // +11 ZK-database (0333, caller-checked, PUBLIC revoked at creation;
    // see definer-inventory L/M), -2 rate-limit definers (0334 zero-IP),
    // +1 auth lockout (0335, hash-bound class N, PUBLIC revoked at creation).
    expect(r.total).toBe(600);
    expect(r.n).toBe(0);
  });

  it("rout_app keeps its entry points; an arbitrary role gets none of them", async () => {
    for (const fn of SAMPLES) {
      const r = (await db.query<{ app: boolean; other: boolean }>(
        `select has_function_privilege('rout_app', $1, 'execute') as app,
                has_function_privilege('rout_check_other_0312', $1, 'execute') as other`, [fn])).rows[0]!;
      expect(r, fn).toEqual({ app: true, other: false });
    }
  });

  it("the 0311 system-only definers did not get rout_app access back", async () => {
    for (const fn of ["public.rout_trust_log(uuid, uuid, text, uuid, jsonb)",
                      "public.rout_booking_ledger_verify()",
                      "public.seed_demo_content(uuid)"]) {
      const r = (await db.query<{ app: boolean; other: boolean }>(
        `select has_function_privilege('rout_app', $1, 'execute') as app,
                has_function_privilege('rout_check_other_0312', $1, 'execute') as other`, [fn])).rows[0]!;
      expect(r, fn).toEqual({ app: false, other: false });
    }
  });

  it("a legitimate rout_app caller still works (wallet_credit for itself)", async () => {
    await db.exec("begin; set local role rout_app;");
    try {
      await db.query("select set_config('rout.current_user_id', $1, true)", [SELF]);
      const b = (await db.query<{ b: number }>(
        "select public.wallet_credit($1::uuid, 500, 'topup', null, 'probe-0312') as b", [SELF])).rows[0]!.b;
      expect(b).toBeGreaterThanOrEqual(500);
    } finally {
      await db.exec("rollback;");
    }
  });
});
