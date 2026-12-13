// @vitest-environment node
/**
 * db/0327 JAR jti-replay op een offline replay van db/: de claim is
 * eenmalig per (client, jti), geïsoleerd per client, ruimt verlopen
 * rijen op, weigert een member-context en geeft rout_app geen directe
 * tabelrechten. Raakt Neon nooit.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const MEMBER = "00000000-0000-4000-8000-000000032701";
const HASH = "j".repeat(43);

let db: PGlite;
beforeAll(async () => {
  db = await replayDb(() => true);
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0327@example.test')
    on conflict (id) do nothing;`);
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

const claim = (client: string, hash: string, expires: string) =>
  db.query<{ ok: boolean }>(
    "select public.rout_oauth_jar_jti_claim($1,$2,$3::timestamptz) as ok",
    [client, hash, expires],
  );
const inTenMinutes = () => new Date(Date.now() + 600_000).toISOString();

describe("db/0327 JAR jti replay", () => {
  it("claims are single-use per client and isolated between clients", async () => {
    await asApp(null, async () => {
      expect((await claim("client-a", HASH, inTenMinutes())).rows[0]?.ok).toBe(true);
      expect((await claim("client-a", HASH, inTenMinutes())).rows[0]?.ok).toBe(false);
      expect((await claim("client-b", HASH, inTenMinutes())).rows[0]?.ok).toBe(true);
      expect((await claim("client-a", "k".repeat(43), inTenMinutes())).rows[0]?.ok).toBe(true);
    }, true);
  });

  it("rejects malformed input and a member context", async () => {
    await asApp(null, async () => {
      expect((await claim("client-a", "short", inTenMinutes())).rows[0]?.ok).toBe(false);
      expect((await claim("", HASH, inTenMinutes())).rows[0]?.ok).toBe(false);
    });
    await expect(
      asApp(MEMBER, async () => {
        await claim("client-a", "m".repeat(43), inTenMinutes());
      }),
    ).rejects.toThrow(/system or admin only/);
  });

  it("cleanup removes expired claims; retention is clamped", async () => {
    await db.exec(
      `insert into public.oauth_jar_jti (client_id, jti_hash, expires_at)
       values ('client-old', '${"o".repeat(43)}', now() - interval '1 hour')
       on conflict do nothing;`,
    );
    await asApp(null, async () => {
      expect((await claim("client-c", "n".repeat(43), inTenMinutes())).rows[0]?.ok).toBe(true);
    }, true);
    const left = await db.query<{ n: number }>(
      "select count(*)::int as n from public.oauth_jar_jti where client_id = 'client-old'",
    );
    expect(left.rows[0]?.n).toBe(0);
    const kept = await db.query<{ secs: number }>(
      `select extract(epoch from (expires_at - now()))::int as secs
         from public.oauth_jar_jti where client_id = 'client-c'`,
    );
    expect(kept.rows[0]!.secs).toBeGreaterThan(0);
    expect(kept.rows[0]!.secs).toBeLessThanOrEqual(900);
  });

  it("rout_app has no direct table rights", async () => {
    await expect(
      asApp(null, async () => {
        await db.query("select * from public.oauth_jar_jti limit 1");
      }),
    ).rejects.toThrow(/permission denied/);
  });
});
