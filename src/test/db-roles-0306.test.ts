// @vitest-environment node
/**
 * db/0306 on an offline replay of db/: deny-by-default default privileges,
 * rout_auth/rout_system capability roles, EXECUTE-revoke for the unwired
 * system definers, and caller-checks on wallet/entitlement/gift/audit.
 * Neon is not touched.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const SELF = "00000000-0000-4000-8000-0000000000c1";
const OTHER = "00000000-0000-4000-8000-0000000000c2";

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${SELF}', 'self-0306@example.test'), ('${OTHER}', 'other-0306@example.test')
    on conflict (id) do nothing;
  `);
}, 300_000);
afterAll(async () => { await db?.close(); });

const one = async <T>(sql: string, params: unknown[] = []) =>
  (await db.query<T>(sql, params)).rows[0]!;

/** Runs `fn` as rout_app with the given member context (null = system/webhook). */
async function asApp<T>(caller: string | null, fn: () => Promise<T>): Promise<T> {
  await db.exec("begin; set local role rout_app;");
  try {
    if (caller) await db.query("select set_config('rout.current_user_id', $1, true)", [caller]);
    return await fn();
  } finally {
    await db.exec("rollback;");
  }
}

describe("db/0306 default privileges are deny-by-default", () => {
  it("new tables and functions get no rout_app or PUBLIC grants", async () => {
    await db.exec(`
      create table public.probe_0306 (id int primary key, note text);
      create function public.probe_0306_fn() returns int language sql as 'select 1';
      create sequence public.probe_0306_seq;
    `);
    try {
      const r = await one<{ tbl: boolean; fn: boolean; seq: boolean; pub_fn: boolean }>(`
        select has_table_privilege('rout_app', 'public.probe_0306', 'select') as tbl,
               has_function_privilege('rout_app', 'public.probe_0306_fn()', 'execute') as fn,
               has_sequence_privilege('rout_app', 'public.probe_0306_seq', 'usage') as seq,
               exists (select 1 from aclexplode((select proacl from pg_proc
                         where oid = 'public.probe_0306_fn()'::regprocedure)) a
                        where a.grantee = 0) as pub_fn`);
      expect(r).toEqual({ tbl: false, fn: false, seq: false, pub_fn: false });
    } finally {
      await db.exec("drop table public.probe_0306; drop function public.probe_0306_fn(); drop sequence public.probe_0306_seq;");
    }
  });
});

describe("db/0306 capability roles", () => {
  it("rout_auth and rout_system are nologin, noinherit, nobypassrls", async () => {
    const rows = (await db.query<{ rolname: string; rolcanlogin: boolean; rolinherit: boolean; rolbypassrls: boolean; rolsuper: boolean }>(
      `select rolname, rolcanlogin, rolinherit, rolbypassrls, rolsuper from pg_roles
        where rolname in ('rout_auth', 'rout_system') order by rolname`)).rows;
    expect(rows).toEqual([
      { rolname: "rout_auth", rolcanlogin: false, rolinherit: false, rolbypassrls: false, rolsuper: false },
      { rolname: "rout_system", rolcanlogin: false, rolinherit: false, rolbypassrls: false, rolsuper: false },
    ]);
  });

  it("rout_app is not a member of rout_auth or rout_system", async () => {
    const r = await one<{ n: number }>(`
      select count(*)::int as n from pg_auth_members m
        join pg_roles granted on granted.oid = m.roleid
        join pg_roles member on member.oid = m.member
       where granted.rolname in ('rout_auth', 'rout_system') and member.rolname = 'rout_app'`);
    expect(r.n).toBe(0);
  });

  it("rout_auth has DML on exactly the six Better Auth tables and nothing in public", async () => {
    const tables = ["user", "session", "account", "verification", "twoFactor", "passkey"];
    for (const t of tables) {
      for (const priv of ["select", "insert", "update", "delete"]) {
        const r = await one<{ ok: boolean }>(
          "select has_table_privilege('rout_auth', $1, $2) as ok", [`neon_auth."${t}"`, priv]);
        expect(r.ok, `${t} ${priv}`).toBe(true);
      }
    }
    for (const t of ["invitation", "jwks", "member", "organization", "project_config"]) {
      const r = await one<{ ok: boolean }>(
        "select has_table_privilege('rout_auth', $1, 'select') as ok", [`neon_auth.${t}`]);
      expect(r.ok, t).toBe(false);
    }
    const pub = await one<{ ok: boolean }>(
      "select has_table_privilege('rout_auth', 'public.users', 'select') as ok");
    expect(pub.ok).toBe(false);
  });

  it("rout_system can execute the signing-key and ledger definers; rout_app lost the ledger ones", async () => {
    const systemFns = [
      "public.rout_oauth_signing_keys_list()",
      "public.rout_oauth_signing_key_rotate(text, jsonb, text, text, text, text)",
      "public.rout_oauth_signing_keys_wipe(text[])",
      "public.rout_mastodon_app_get(text, text)",
      "public.rout_mastodon_app_put(text, text, text, text)",
    ];
    for (const fn of systemFns) {
      const r = await one<{ ok: boolean }>(
        "select has_function_privilege('rout_system', $1, 'execute') as ok", [fn]);
      expect(r.ok, fn).toBe(true);
    }
    const revoked = [
      "public.rout_booking_ledger_attest(bigint, text, text)",
      "public.rout_booking_ledger_attestations(bigint, integer)",
      "public.rout_booking_ledger_drift()",
      "public.rout_booking_ledger_pending_hosts(text, integer)",
      "public.rout_booking_ledger_unsigned(text, integer)",
      "public.rout_booking_ledger_verify()",
      "public.rout_booking_request_create(uuid, text, text, date, text, text, integer, text)",
    ];
    for (const fn of revoked) {
      const r = await one<{ app: boolean; sys: boolean }>(
        `select has_function_privilege('rout_app', $1, 'execute') as app,
                has_function_privilege('rout_system', $1, 'execute') as sys`, [fn]);
      expect(r, fn).toEqual({ app: false, sys: true });
    }
  });
});

describe("db/0306 caller-checks", () => {
  it("wallet_credit/debit refuse a signed-in caller acting on someone else", async () => {
    await asApp(SELF, async () => {
      await expect(db.query("select public.wallet_credit($1::uuid, 500, 'topup', null, 'probe-0306')", [OTHER]))
        .rejects.toThrow(/caller may only credit itself/);
    });
    await db.exec("rollback;").catch(() => undefined);
    await asApp(SELF, async () => {
      await expect(db.query("select public.wallet_debit($1::uuid, 100, null, null)", [OTHER]))
        .rejects.toThrow(/caller may only debit itself/);
    });
    await db.exec("rollback;").catch(() => undefined);
  });

  it("wallet_credit still works for the caller itself and without context (webhook)", async () => {
    const own = await asApp(SELF, async () =>
      (await db.query<{ b: number }>(
        "select public.wallet_credit($1::uuid, 500, 'topup', null, 'probe-0306-own') as b", [SELF])).rows[0]!.b);
    expect(own).toBeGreaterThanOrEqual(500);
    const system = await asApp(null, async () =>
      (await db.query<{ b: number }>(
        "select public.wallet_credit($1::uuid, 700, 'topup', null, 'probe-0306-sys') as b", [OTHER])).rows[0]!.b);
    expect(system).toBeGreaterThanOrEqual(700);
  });

  it("entitlement redeem and gift activation refuse a non-admin session", async () => {
    await asApp(SELF, async () => {
      await expect(db.query(
        "select public.rout_entitlement_redeem_plus($1::uuid, $2::uuid)", [OTHER, OTHER]))
        .rejects.toThrow(/caller may only redeem for itself/);
    });
    await db.exec("rollback;").catch(() => undefined);
    await asApp(SELF, async () => {
      await expect(db.query(
        "select public.rout_gift_card_activate($1::uuid, null, 1, null, null)", [OTHER]))
        .rejects.toThrow(/system or admin only/);
    });
    await db.exec("rollback;").catch(() => undefined);
    // Without context the gift path still answers (not_found), as the webhook needs.
    const outcome = await asApp(null, async () =>
      (await db.query<{ r: { outcome: string } }>(
        "select public.rout_gift_card_activate($1::uuid, null, 1, null, null) as r", [OTHER])).rows[0]!.r.outcome);
    expect(outcome).toBe("not_found");
  });

  it("audit_write refuses forging another actor, allows self and system events", async () => {
    await asApp(SELF, async () => {
      await expect(db.query(
        "select public.rout_audit_write('probe.event', $1, $1, null, null, '{}'::jsonb)", [OTHER]))
        .rejects.toThrow(/caller may only audit itself/);
    });
    await db.exec("rollback;").catch(() => undefined);
    await asApp(SELF, async () => {
      await db.query(
        "select public.rout_audit_write('probe.event', $1, $1, null, null, '{}'::jsonb)", [SELF]);
    });
    await asApp(null, async () => {
      await db.query(
        "select public.rout_audit_write('probe.system', $1, null, null, null, '{}'::jsonb)", [OTHER]);
    });
  });
});
