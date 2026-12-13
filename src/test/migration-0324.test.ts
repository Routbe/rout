// @vitest-environment node
/**
 * db/0324 S1 read-only, domein auth/vault/kaart/anon: vault-geheim-reads
 * en kaartstatus weigeren een gewone sessie, werken context-loos/admin;
 * interne anon-helpers verliezen rout_app-EXECUTE; onboarding-draft-get
 * volgt put/drop (e-mail-key alleen eigenaar, token-key gebonden);
 * al-gebonden caller-functies houden hun binding. Neon niet geraakt.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const MEMBER = "00000000-0000-4000-8000-0000000000d1";
const ADMIN = "00000000-0000-4000-8000-0000000000d2";
const OTHER = "00000000-0000-4000-8000-0000000000d3";
const GUARD = /system or admin only|caller mismatch/;

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0324@example.test'), ('${ADMIN}', 'admin-0324@example.test'),
      ('${OTHER}', 'other-0324@example.test')
    on conflict (id) do nothing;
    insert into public.user_roles (user_id, role) values ('${ADMIN}', 'admin')
    on conflict do nothing;
    insert into public.onboarding_drafts (email, draft) values
      ('other-0324@example.test', '{"step":1}'::jsonb),
      ('member-0324@example.test', '{"step":2}'::jsonb),
      ('token:${"e".repeat(64)}', '{"step":3}'::jsonb)
    on conflict (email) do update set draft = excluded.draft;`);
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
  `select vault_enclave.pake_login_denied('${OTHER}'::uuid)`,
  `select vault_enclave.pake_registered('${OTHER}'::uuid)`,
  "select * from vault_enclave.pake_registration_for_login(decode('00', 'hex'))",
  "select * from vault_enclave.pake_setup_active()",
  "select * from vault_enclave.sdm_tap_fleet_keys()",
  "select * from vault_enclave.server_key_active()",
  "select * from vault_enclave.server_key_get(decode('00000000000000000000000000000000', 'hex'))",
  "select public.rout_card_design('serial')",
  "select public.rout_card_frozen('serial')",
  `select public.rout_card_status_by_hardware('${OTHER}'::uuid)`,
  "select public.rout_card_status_by_serial('serial')",
  `select public.rout_public_owner_is_minor('${OTHER}'::uuid)`,
  `select public.rout_user_is_minor('${OTHER}'::uuid)`,
];

describe("db/0324 S1 auth/vault/kaart/anon", () => {
  it("a signed-in non-admin cannot read vault secrets or card/minor state", async () => {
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

  it("card generation is self/admin/system only", async () => {
    await asApp(MEMBER, async () => {
      await q(`select public.rout_card_generation('${MEMBER}'::uuid)`);
    });
    await asApp(MEMBER, async () => {
      await expect(db.query(`select public.rout_card_generation('${OTHER}'::uuid)`)).rejects.toThrow(GUARD);
    });
  });

  it("onboarding draft: e-mail key is owner-bound, token key is the capability", async () => {
    await asApp(MEMBER, async () => {
      expect((await q("select public.rout_onboarding_draft_get('member-0324@example.test') as d"))[0]!["d"])
        .toMatchObject({ step: 2 });
      expect((await q(`select public.rout_onboarding_draft_get('token:${"e".repeat(64)}') as d`))[0]!["d"])
        .toMatchObject({ step: 3 });
    });
    await asApp(MEMBER, async () => {
      await expect(db.query("select public.rout_onboarding_draft_get('other-0324@example.test')"))
        .rejects.toThrow(GUARD);
    });
  });

  it("internal anon helpers lost rout_app EXECUTE; public chain stays public", async () => {
    for (const f of [
      "vault_enclave.anon_ledger_append(text, text, text, bigint, bytea, bytea, bytea, bytea, bytea)",
      "vault_enclave.anon_merge_host(uuid, uuid)",
      "vault_enclave.anon_purge_host(uuid)",
      "vault_enclave.anon_retire_chain(text)",
      "vault_enclave.anon_stepup(uuid, uuid)",
    ]) {
      const rows = await q(
        `select has_function_privilege('rout_app', $1, 'execute') as app,
                has_function_privilege('rout_system', $1, 'execute') as sys`, [f]);
      expect(rows[0], f).toMatchObject({ app: false, sys: true });
    }
    await asApp(MEMBER, async () => {
      expect((await q("select vault_enclave.anon_host_chain('nope') as c"))[0]!["c"])
        .toMatchObject({ found: false });
    });
  });

  it("already-bound caller functions keep their binding markers", async () => {
    const rows = await q(`
      select p.proname as n, pg_get_functiondef(p.oid) as def
        from pg_proc p join pg_namespace s on s.oid = p.pronamespace
       where (s.nspname, p.proname) in
         (('vault_enclave','list_sdm_batches'), ('vault_enclave','member_card_factor'),
          ('vault_enclave','my_passkey_attestations'), ('vault_enclave','recovery_v4_material'),
          ('public','rout_identity_labels_get'), ('public','rout_anon_booking_purge'))`);
    expect(rows.length).toBeGreaterThanOrEqual(6);
    for (const r of rows) {
      expect(String(r["def"]), String(r["n"]))
        .toMatch(/caller_user_id|rout_identity_account_visible|rout_purge_due/);
    }
  });
});
