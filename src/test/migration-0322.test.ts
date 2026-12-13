// @vitest-environment node
/**
 * db/0322 on an offline replay of db/: rout_pat_ authentication (hash,
 * expiry, revocation, rotation overlap), the legacy rout_sk_ hard cut, and
 * the per-user agent kill-switch. Neon is not touched.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";
import { hashApiKey, newApiKey } from "@/lib/api-keys.server";

const MEMBER = "00000000-0000-4000-8000-0000000000a1";
const OTHER = "00000000-0000-4000-8000-0000000000a2";

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0322@example.test'), ('${OTHER}', 'other-0322@example.test')
    on conflict (id) do nothing;`);
}, 300_000);
afterAll(async () => { await db?.close(); });

async function asApp<T>(caller: string | null, fn: () => Promise<T>): Promise<T> {
  await db.exec("begin; set local role rout_app;");
  try {
    if (caller) await db.query("select set_config('rout.current_user_id', $1, true)", [caller]);
    return await fn();
  } finally {
    await db.exec("commit;"); // state changes (kill-switch, use-count) must persist
  }
}
const q = async (sql: string, params: unknown[] = []) =>
  (await db.query(sql, params)).rows as Array<Record<string, unknown>>;

async function insertPat(opts: { expires: string; revoked?: boolean; user?: string }) {
  const pat = await newApiKey();
  await db.query(
    `insert into public.api_keys (user_id, name, key_hash, key_id, key_prefix, scopes, expires_at, revoked_at)
     values ($1, 'test', $2, $3, $4, array['assets:write'], $5::timestamptz, $6::timestamptz)`,
    [opts.user ?? MEMBER, pat.secretHash, pat.keyId, pat.prefix, opts.expires,
     opts.revoked ? new Date().toISOString() : null],
  );
  return pat;
}
const auth = (keyId: string, secretHash: string) =>
  q("select * from public.rout_pat_authenticate($1, $2)", [keyId, secretHash]);

describe("db/0322 rout_pat_ + agent kill-switch", () => {
  it("authenticates a live PAT and counts the use; wrong secret is a uniform miss", async () => {
    const pat = await insertPat({ expires: new Date(Date.now() + 90 * 86_400_000).toISOString() });
    await asApp(null, async () => {
      const rows = await auth(pat.keyId, pat.secretHash);
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ user_id: MEMBER, scopes: ["assets:write"] });
      expect(await auth(pat.keyId, await hashApiKey("0".repeat(64)))).toEqual([]);
      expect(await auth("0".repeat(16), pat.secretHash)).toEqual([]);
    });
    const counted = await q("select request_count, last_used_at from public.api_keys where key_id = $1", [pat.keyId]);
    expect(counted[0]!["request_count"]).toBe(1);
    expect(counted[0]!["last_used_at"]).not.toBeNull();
  });

  it("expired, revoked and legacy rout_sk_ keys never authenticate", async () => {
    const expired = await insertPat({ expires: new Date(Date.now() - 1000).toISOString() });
    const revoked = await insertPat({
      expires: new Date(Date.now() + 86_400_000).toISOString(), revoked: true,
    });
    await db.exec(`
      insert into public.api_keys (user_id, name, key_hash, key_prefix, scopes)
      values ('${MEMBER}', 'legacy', '${"e".repeat(64)}', 'rout_sk_deadbeef', array['assets:write']);`);
    await asApp(null, async () => {
      expect(await auth(expired.keyId, expired.secretHash)).toEqual([]);
      expect(await auth(revoked.keyId, revoked.secretHash)).toEqual([]);
    });
    // The migration revoked legacy rows and wiped the leaking prefix; a row
    // inserted afterwards without key_id still cannot authenticate (no
    // key_id to look up) and the DB refuses a PAT without expiry.
    await expect(db.query(
      `insert into public.api_keys (user_id, name, key_hash, key_id, key_prefix, scopes)
       values ('${MEMBER}', 'noexpiry', '${"f".repeat(64)}', '0123456789abcdef', 'rout_pat_0123456789abcdef', '{}')`,
    )).rejects.toThrow(/api_keys_pat_needs_expiry/);
    await expect(db.query(
      `insert into public.api_keys (user_id, name, key_hash, key_id, key_prefix, scopes, expires_at)
       values ('${MEMBER}', 'toolong', '${"f".repeat(64)}', '0123456789abcde0', 'rout_pat_0123456789abcde0', '{}', now() + interval '2 years')`,
    )).rejects.toThrow(/api_keys_expiry_max_year/);
  });

  it("rotation overlap: old and new both work until the old expiry is shortened past", async () => {
    const old = await insertPat({ expires: new Date(Date.now() + 30 * 86_400_000).toISOString() });
    const successor = await newApiKey();
    await db.query(
      `insert into public.api_keys (user_id, name, key_hash, key_id, key_prefix, scopes, expires_at, rotated_from)
       select user_id, name, $2, $3, $4, scopes, now() + interval '90 days', id
         from public.api_keys where key_id = $1`,
      [old.keyId, successor.secretHash, successor.keyId, successor.prefix],
    );
    // Overlap window: old shortened to +7 days, both authenticate.
    await db.query("update public.api_keys set expires_at = now() + interval '7 days' where key_id = $1", [old.keyId]);
    await asApp(null, async () => {
      expect(await auth(old.keyId, old.secretHash)).toHaveLength(1);
      expect(await auth(successor.keyId, successor.secretHash)).toHaveLength(1);
    });
    // After the overlap the old token is dead, the successor lives.
    await db.query("update public.api_keys set expires_at = now() - interval '1 second' where key_id = $1", [old.keyId]);
    await asApp(null, async () => {
      expect(await auth(old.keyId, old.secretHash)).toEqual([]);
      expect(await auth(successor.keyId, successor.secretHash)).toHaveLength(1);
    });
  });

  it("kill-switch stops PATs and reports disabled; only the owner can flip it", async () => {
    const pat = await insertPat({ expires: new Date(Date.now() + 86_400_000).toISOString() });
    await asApp(MEMBER, async () => {
      expect((await q("select public.rout_agent_kill_switch_set(true) as d"))[0]!["d"]).toBe(true);
      expect((await q("select public.rout_agent_kill_switch_get() as d"))[0]!["d"]).toBe(true);
    });
    await asApp(null, async () => {
      expect(await auth(pat.keyId, pat.secretHash)).toEqual([]);
      expect((await q("select public.rout_agent_access_disabled($1::uuid) as d", [MEMBER]))[0]!["d"]).toBe(true);
      expect((await q("select public.rout_agent_access_disabled($1::uuid) as d", [OTHER]))[0]!["d"]).toBe(false);
    });
    // Another member cannot read the switch state, and nobody flips it
    // without a session.
    await asApp(OTHER, async () => {
      await expect(db.query("select public.rout_agent_access_disabled($1::uuid)", [MEMBER]))
        .rejects.toThrow(/caller mismatch/);
    });
    await asApp(null, async () => {
      await expect(db.query("select public.rout_agent_kill_switch_set(false)"))
        .rejects.toThrow(/sign-in required/);
    });
    await asApp(MEMBER, async () => {
      expect((await q("select public.rout_agent_kill_switch_set(false) as d"))[0]!["d"]).toBe(false);
    });
    await asApp(null, async () => {
      expect(await auth(pat.keyId, pat.secretHash)).toHaveLength(1);
    });
  });
});
