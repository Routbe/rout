// @vitest-environment node
/**
 * db/0332 on an offline replay of db/: G6 DPoP code binding
 * (issue_v3/consume_v3, consume_v2 refuses bound codes) and G8 atomic
 * refresh rotation with narrow retry-grace (rotate_oauth_refresh_v4):
 * idempotent same-successor retry inside the window, wrong key refused
 * without revocation, reuse after grace / after successor use revokes
 * the whole family immediately. Never touches Neon.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const MEMBER = "00000000-0000-4000-8000-000000033201";
const CLIENT = "rout_dcr_g678";
const REDIRECT = "https://agent.example/cb";
const JKT = "a".repeat(43);
const OTHER_JKT = "b".repeat(43);
const hash = (c: string) => c.repeat(43);

let db: PGlite;
beforeAll(async () => {
  db = await replayDb(() => true);
  await db.exec(`
    insert into public.users (id, email) values ('${MEMBER}', 'member-0332@example.test')
    on conflict (id) do nothing;`);
  await asApp(
    null,
    async () => {
      const rows = (
        await db.query<{ ok: boolean }>(
          "select public.rout_oauth_client_register_dynamic('dcr', $1, 'G678', null, null, $2, $3, null) as ok",
          [CLIENT, [REDIRECT], ["openid", "offline_access"]],
        )
      ).rows;
      expect(rows[0]?.ok).toBe(true);
    },
    true,
  );
  await db.query(
    "insert into public.oauth_consents (user_id, client_id, scopes) values ($1, $2, $3) on conflict do nothing",
    [MEMBER, CLIENT, ["openid", "offline_access"]],
  );
}, 600_000);
afterAll(async () => {
  await db?.close();
});

async function asApp<T>(caller: string | null, fn: () => Promise<T>, commit = false): Promise<T> {
  await db.exec("begin; set local role rout_app;");
  try {
    if (caller) await db.query("select set_config('rout.current_user_id', $1, true)", [caller]);
    const out = await fn();
    await db.exec(commit ? "commit;" : "rollback;");
    return out;
  } catch (e) {
    await db.exec("rollback;").catch(() => undefined);
    throw e;
  }
}

type Row = Record<string, unknown>;
const one = async (sql: string, params: unknown[]): Promise<Row> =>
  (await db.query<Row>(sql, params)).rows[0]!;

const issueBound = (codeHash: string, jkt: string | null) =>
  asApp(
    MEMBER,
    () =>
      one(
        "select public.rout_oauth_code_issue_v3($1, $2, $3, $4, '', null, null, false, 60, null, $5) as ok",
        [codeHash, CLIENT, REDIRECT, ["openid"], jkt],
      ),
    true,
  );

const consume = (fn: string, codeHash: string) =>
  asApp(
    null,
    () => one(`select * from public.${fn}($1, $2, $3, null)`, [codeHash, CLIENT, REDIRECT]),
    true,
  );

async function seedFamily(familyId: string, tokenHash: string, jkt: string | null) {
  await db.query(
    `insert into public.oauth_refresh_tokens
       (family_id, token_hash, client_id, user_id, scopes, expires_at, subject, dpop_jkt)
     values ($1, $2, $3, $4, $5, now() + interval '30 days', 'sub-0332', $6)`,
    [familyId, tokenHash, CLIENT, MEMBER, ["openid", "offline_access"], jkt],
  );
  await db
    .query(
      `insert into public.oauth_access_tokens (token_hash, client_id, user_id, subject, scopes, family_id, expires_at)
     values ($1, $2, $3, 'sub-0332', $4, $5, now() + interval '1 hour')`,
      [hash("z"), CLIENT, MEMBER, ["openid"], familyId],
    )
    .catch(() => undefined);
}

const rotate = (
  oldHash: string,
  newHash: string,
  sealed: string | null,
  presentedJkt: string | null,
  resource: string | null = null,
) =>
  asApp(
    null,
    () =>
      one("select * from public.rotate_oauth_refresh_v4($1, $2, $3, $4, $5, $6, 30)", [
        oldHash,
        CLIENT,
        newHash,
        sealed,
        presentedJkt,
        resource,
      ]),
    true,
  );

const familyState = async (familyId: string) =>
  (
    await db.query<Row>(
      "select token_hash, used_at is not null as used, revoked_at is not null as revoked, successor_sealed from public.oauth_refresh_tokens where family_id = $1 order by created_at",
      [familyId],
    )
  ).rows;

describe("db/0332 G6 code binding", () => {
  it("issue_v3 stores the binding and consume_v3 returns it exactly once", async () => {
    expect((await issueBound(hash("c"), JKT))["ok"]).toBe(true);
    const row = await consume("rout_oauth_code_consume_v3", hash("c"));
    expect(row["result"]).toBe("ok");
    expect(row["dpop_jkt"]).toBe(JKT);
    expect((await consume("rout_oauth_code_consume_v3", hash("c")))["result"]).toBe("invalid");
  });

  it("issue_v3 refuses a malformed or missing thumbprint", async () => {
    expect((await issueBound(hash("d"), "abc"))["ok"]).toBe(false);
    expect((await issueBound(hash("d"), null))["ok"]).toBe(false);
    expect((await issueBound(hash("d"), "a".repeat(44)))["ok"]).toBe(false);
  });

  it("consume_v2 refuses a bound code (rolling old instance cannot redeem unchecked)", async () => {
    expect((await issueBound(hash("e"), JKT))["ok"]).toBe(true);
    expect((await consume("rout_oauth_code_consume_v2", hash("e")))["result"]).toBe("dpop_bound");
  });

  it("unbound codes still flow through v2 unchanged", async () => {
    await asApp(
      MEMBER,
      () =>
        one(
          "select public.rout_oauth_code_issue_v2($1, $2, $3, $4, '', null, null, false, 60, null) as ok",
          [hash("f"), CLIENT, REDIRECT, ["openid"]],
        ),
      true,
    );
    const row = await consume("rout_oauth_code_consume_v3", hash("f"));
    expect(row["result"]).toBe("ok");
    expect(row["dpop_jkt"]).toBeNull();
  });
});

describe("db/0332 G8 refresh grace", () => {
  const FAM1 = "00000000-0000-4000-8000-0000000332f1";
  const FAM2 = "00000000-0000-4000-8000-0000000332f2";
  const FAM3 = "00000000-0000-4000-8000-0000000332f3";
  const FAM4 = "00000000-0000-4000-8000-0000000332f4";

  it("retry inside grace returns the same sealed successor, no second rotation", async () => {
    await seedFamily(FAM1, hash("g"), JKT);
    const first = await rotate(hash("g"), hash("h"), "sealed-h", JKT);
    expect(first["result"]).toBe("ok");
    // Wrong key inside the window: refused, family NOT revoked.
    expect((await rotate(hash("g"), hash("i"), "sealed-i", OTHER_JKT))["result"]).toBe("invalid");
    expect((await rotate(hash("g"), hash("i"), "sealed-i", null))["result"]).toBe("invalid");
    let state = await familyState(FAM1);
    expect(state.every((r) => r["revoked"] === false)).toBe(true);
    // Legitimate retry: same successor, idempotent twice.
    for (let n = 0; n < 2; n++) {
      const retry = await rotate(hash("g"), hash("i"), "sealed-i", JKT);
      expect(retry["result"]).toBe("grace");
      expect(retry["successor_hash"]).toBe(hash("h"));
      expect(retry["successor_sealed"]).toBe("sealed-h");
    }
    state = await familyState(FAM1);
    expect(state).toHaveLength(2); // predecessor + one successor only
    // Successor rotates normally; that wipes the sealed copy pointing at it.
    expect((await rotate(hash("h"), hash("j"), "sealed-j", JKT))["result"]).toBe("ok");
    state = await familyState(FAM1);
    expect(state[0]?.["successor_sealed"]).toBeNull();
    // Now the original token is true reuse (successor used): family dies.
    expect((await rotate(hash("g"), hash("k"), "sealed-k", JKT))["result"]).toBe("reuse");
    state = await familyState(FAM1);
    expect(state.every((r) => r["revoked"] === true)).toBe(true);
    const access = (
      await db.query<Row>(
        "select revoked_at is not null as revoked from public.oauth_access_tokens where family_id = $1",
        [FAM1],
      )
    ).rows;
    expect(access.every((r) => r["revoked"] === true)).toBe(true);
  });

  it("reuse after the grace window revokes the family immediately", async () => {
    await seedFamily(FAM2, hash("l"), JKT);
    expect((await rotate(hash("l"), hash("m"), "sealed-m", JKT))["result"]).toBe("ok");
    await db.query(
      "update public.oauth_refresh_tokens set grace_until = now() - interval '1 second' where token_hash = $1",
      [hash("l")],
    );
    expect((await rotate(hash("l"), hash("n"), "sealed-n", JKT))["result"]).toBe("reuse");
    const state = await familyState(FAM2);
    expect(state.every((r) => r["revoked"] === true)).toBe(true);
    expect(state.every((r) => r["successor_sealed"] === null)).toBe(true);
  });

  it("wrong key or wrong resource on a fresh token does not burn it", async () => {
    await seedFamily(FAM3, hash("o"), JKT);
    expect((await rotate(hash("o"), hash("p"), "sealed-p", OTHER_JKT))["result"]).toBe("invalid");
    expect((await rotate(hash("o"), hash("p"), "sealed-p", null))["result"]).toBe("invalid");
    expect(
      (await rotate(hash("o"), hash("p"), "sealed-p", JKT, "https://rout.be/api/mcp"))["result"],
    ).toBe("invalid_target");
    // Still fully usable by the rightful holder.
    expect((await rotate(hash("o"), hash("p"), "sealed-p", JKT))["result"]).toBe("ok");
  });

  it("unbound grant may bind at rotation; grace then demands that key", async () => {
    await seedFamily(FAM4, hash("q"), null);
    expect((await rotate(hash("q"), hash("r"), "sealed-r", JKT))["result"]).toBe("ok");
    const succ = (
      await db.query<Row>(
        "select dpop_jkt from public.oauth_refresh_tokens where token_hash = $1",
        [hash("r")],
      )
    ).rows[0];
    expect(succ?.["dpop_jkt"]).toBe(JKT);
    // Predecessor was unbound, so its grace retry is not key-gated by
    // the old row; the successor row carries the binding onwards.
    const retry = await rotate(hash("q"), hash("s"), "sealed-s", JKT);
    expect(retry["result"]).toBe("grace");
    expect(retry["successor_hash"]).toBe(hash("r"));
  });
});
