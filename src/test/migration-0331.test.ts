// @vitest-environment node
/**
 * db/0331 over the real SQL (PGlite): ZK tables closed to rout_app,
 * caller checks on every definer, anti-resurrection tombstone,
 * shredding state machine, blind lookup system-only, anchor idempotency.
 */
import { PGlite } from "@electric-sql/pglite";
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

let db: PGlite;
type Row = Record<string, unknown>;
const q = async (sql: string, params: unknown[] = []): Promise<Row[]> =>
  (await db.query<Row>(sql, params)).rows;

const ALICE = "11111111-1111-4111-8111-111111111111";
const BOB = "22222222-2222-4222-8222-222222222222";
const WRAPPED = "vault:v1:AAAAAAAAAAAAAAAAAAAAAAAA";
const SEALED = `zk1.${"A".repeat(16)}.${"B".repeat(32)}`;

beforeAll(async () => {
  db = new PGlite();
  await db.exec(`
    create role rout_app;
    create role rout_merge_executor;
    create function public.rout_merge_assert(p_ok boolean, p_code text) returns void
      language plpgsql as $$ begin if not p_ok then raise exception '%', p_code; end if; end $$;
    -- Minimal stand-in with the guard anchor 0331 patches (db/0289 pattern).
    create function public.execute_account_merge(text, text, text, text) returns void
      language plpgsql as $fn$
      declare v_secondary uuid;
      begin
        perform public.rout_merge_assert((not exists (select 1 from public.users where id = v_secondary)), 'merge_blocked:verified_identity_nullifiers');
        delete from public.users where id=v_secondary;
      end $fn$;
    create table public.users (
      id uuid primary key,
      latest_audit_hash text check (latest_audit_hash is null or latest_audit_hash ~ '^[0-9a-f]{64}$')
    );
    insert into public.users values
      ('${ALICE}', '${"1".repeat(64)}'),
      ('${BOB}', '${"2".repeat(64)}');
    create function public.rout_current_user_id() returns uuid
      language sql stable as $$ select nullif(current_setting('rout.test_user', true), '')::uuid $$;
    create function public.rout_caller_is_admin() returns boolean
      language sql stable as $$ select coalesce(current_setting('rout.test_admin', true), '') = '1' $$;
  `);
  await db.exec(
    readFileSync(new URL("../../db/0331_zk_user_keys_blind_index_anchor.sql", import.meta.url), "utf8"),
  );
}, 30_000);
afterAll(async () => db?.close());

describe("db/0331 zk user keys, blind index, anchor", () => {
  it("registers a key only under its deterministic name", async () => {
    expect(
      (await q(`select public.rout_zk_key_register('${ALICE}', 'rout-user-${ALICE}', '${WRAPPED}', 1) as r`))[0]!["r"],
    ).toBe("registered");
    expect(
      (await q(`select public.rout_zk_key_register('${ALICE}', 'rout-user-${ALICE}', '${WRAPPED}', 1) as r`))[0]!["r"],
    ).toBe("exists");
    await expect(
      q(`select public.rout_zk_key_register('${BOB}', 'rout-user-${ALICE}', '${WRAPPED}', 1)`),
    ).rejects.toThrow(/22023|key name/);
  });

  it("sealed fields and blind indexes round-trip while active", async () => {
    expect((await q(`select public.rout_zk_sealed_put('${ALICE}', 'email', '${SEALED}') as ok`))[0]!["ok"]).toBe(true);
    expect((await q(`select public.rout_zk_sealed_get('${ALICE}', 'email') as ct`))[0]!["ct"]).toBe(SEALED);
    expect(
      (await q(`select public.rout_zk_blind_put('${ALICE}', 'email', decode('${"ab".repeat(32)}', 'hex'), 1) as ok`))[0]!["ok"],
    ).toBe(true);
    expect(
      (await q(`select public.rout_zk_blind_lookup('email', decode('${"ab".repeat(32)}', 'hex'), 1) as u`))[0]!["u"],
    ).toBe(ALICE);
    expect(
      (await q(`select public.rout_zk_blind_lookup('email', decode('${"cd".repeat(32)}', 'hex'), 1) as u`))[0]!["u"],
    ).toBeNull();
  });

  it("a signed-in user cannot touch another user's key, fields or lookup", async () => {
    await db.exec(`set rout.test_user = '${BOB}'`);
    try {
      await expect(q(`select * from public.rout_zk_key_get('${ALICE}')`)).rejects.toThrow(/42501|self/);
      await expect(q(`select public.rout_zk_sealed_get('${ALICE}', 'email')`)).rejects.toThrow(/42501|self/);
      await expect(
        q(`select public.rout_zk_blind_lookup('email', decode('${"ab".repeat(32)}', 'hex'), 1)`),
      ).rejects.toThrow(/42501|system or admin/);
      await expect(q(`select * from public.rout_zk_shred_begin('${ALICE}')`)).rejects.toThrow(
        /42501|system or admin/,
      );
      // Own row is fine.
      expect(await q(`select * from public.rout_zk_key_get('${BOB}')`)).toEqual([]);
    } finally {
      await db.exec("reset rout.test_user");
    }
  });

  it("tables are closed to rout_app and PUBLIC (0309 deny-by-default)", async () => {
    const rows = await q(`
      select table_name, grantee, privilege_type
      from information_schema.role_table_grants
      where table_schema = 'public'
        and table_name in ('zk_user_keys', 'zk_sealed_fields', 'zk_blind_indexes', 'zk_audit_anchors')
        and grantee in ('rout_app', 'PUBLIC')`);
    expect(rows).toEqual([]);
    const rls = await q(`
      select relname, relrowsecurity from pg_class
      where relname in ('zk_user_keys', 'zk_sealed_fields', 'zk_blind_indexes', 'zk_audit_anchors')
      order by relname`);
    expect(rls.every((r) => r["relrowsecurity"] === true)).toBe(true);
  });

  it("shredding blocks seals, complete wipes rows, tombstone blocks re-register", async () => {
    // Complete without begin is refused (order cannot be bypassed).
    expect((await q(`select public.rout_zk_shred_complete('${ALICE}') as ok`))[0]!["ok"]).toBe(false);

    const begun = await q(`select * from public.rout_zk_shred_begin('${ALICE}')`);
    expect(begun).toEqual([{ status: "shredding", transit_key_name: `rout-user-${ALICE}` }]);
    // Idempotent retry sees the same state.
    expect((await q(`select * from public.rout_zk_shred_begin('${ALICE}')`))[0]!["status"]).toBe("shredding");
    // No new ciphertext under a dying DEK.
    expect((await q(`select public.rout_zk_sealed_put('${ALICE}', 'email', '${SEALED}') as ok`))[0]!["ok"]).toBe(false);
    expect(
      (await q(`select public.rout_zk_blind_put('${ALICE}', 'email', decode('${"ab".repeat(32)}', 'hex'), 1) as ok`))[0]!["ok"],
    ).toBe(false);

    expect((await q(`select public.rout_zk_shred_complete('${ALICE}') as ok`))[0]!["ok"]).toBe(true);
    const row = (await q(`select * from public.rout_zk_key_get('${ALICE}')`))[0]!;
    expect(row["status"]).toBe("shredded");
    expect(row["wrapped_dek"]).toBeNull();
    expect((await q(`select public.rout_zk_sealed_get('${ALICE}', 'email') as ct`))[0]!["ct"]).toBeNull();
    expect(
      (await q(`select public.rout_zk_blind_lookup('email', decode('${"ab".repeat(32)}', 'hex'), 1) as u`))[0]!["u"],
    ).toBeNull();
    // Anti-resurrection: even system context cannot re-register.
    await expect(
      q(`select public.rout_zk_key_register('${ALICE}', 'rout-user-${ALICE}', '${WRAPPED}', 1)`),
    ).rejects.toThrow(/42501|shredded/);
  });

  it("disclosure heads return hashes only, sorted, system-only", async () => {
    const heads = await q("select public.rout_zk_disclosure_heads() as head");
    expect(heads.map((r) => r["head"])).toEqual(["1".repeat(64), "2".repeat(64)]);
    await db.exec(`set rout.test_user = '${BOB}'`);
    try {
      await expect(q("select public.rout_zk_disclosure_heads()")).rejects.toThrow(/42501|system or admin/);
    } finally {
      await db.exec("reset rout.test_user");
    }
  });

  it("anchor record is idempotent per entry hash and latest reads back", async () => {
    const args = `'2026-12-13', 7, '${"a".repeat(64)}', '${"b".repeat(64)}', '${"c".repeat(64)}', 0`;
    const first = (await q(`select public.rout_zk_anchor_record(${args}) as id`))[0]!["id"];
    const second = (await q(`select public.rout_zk_anchor_record(${args}) as id`))[0]!["id"];
    expect(second).toBe(first);
    const latest = (await q("select * from public.rout_zk_anchor_latest()"))[0]!;
    expect(latest["last_hash"]).toBe("a".repeat(64));
    expect(Number(latest["tlog_index"])).toBe(0);
  });
});
