// @vitest-environment node
/**
 * db/0326 S1 read-only, domein publiek profiel/workspace/social: de twee
 * echte lekken worden gedicht (prive/banned/suspended profiel via
 * get_public_profile, target_url van disabled/expired short link), de
 * rest blijft bewust publiek. Neon wordt niet geraakt.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const MEMBER = "00000000-0000-4000-8000-0000000000a1";
const ADMIN = "00000000-0000-4000-8000-0000000000a2";
const PRIVATE = "00000000-0000-4000-8000-0000000000a3";
const BANNED = "00000000-0000-4000-8000-0000000000a4";

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0326@example.test'), ('${ADMIN}', 'admin-0326@example.test'),
      ('${PRIVATE}', 'private-0326@example.test'), ('${BANNED}', 'banned-0326@example.test')
    on conflict (id) do nothing;
    insert into public.user_roles (user_id, role) values ('${ADMIN}', 'admin')
    on conflict do nothing;
    insert into public.profiles (id, username, display_prefs, forwarding_email, show_email_publicly, handle_grant) values
      ('${MEMBER}', 'pub0326', '{"publicProfile":true}'::jsonb, 'pub@example.test', false, 'root-handle-fixture'),
      ('${PRIVATE}', 'priv0326', '{"publicProfile":false}'::jsonb, 'priv@example.test', true, 'root-handle-fixture')
    on conflict (id) do update set username = excluded.username,
      display_prefs = excluded.display_prefs, forwarding_email = excluded.forwarding_email,
      show_email_publicly = excluded.show_email_publicly, handle_grant = excluded.handle_grant, verified = true;
    insert into public.profiles (id, username, is_banned, handle_grant) values
      ('${BANNED}', 'ban0326', true, 'root-handle-fixture')
    on conflict (id) do update set username = excluded.username, is_banned = true, handle_grant = excluded.handle_grant, verified = true;
    insert into public.tracked_qrs (slug, dashboard_token, target_type, target_url, is_active, user_id) values
      ('ok0326', 'tok-ok', 'url', 'https://example.test/ok', true, '${MEMBER}'),
      ('off0326', 'tok-off', 'url', 'https://example.test/secret', false, '${MEMBER}')
    on conflict do nothing;`);
  await db.exec(`
    insert into public.tracked_qrs (slug, dashboard_token, target_type, target_url, is_active, expires_at, user_id) values
      ('exp0326', 'tok-exp', 'url', 'https://example.test/expired', true, now() - interval '1 day', '${MEMBER}')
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

describe("db/0326 S1 publiek profiel/workspace/social", () => {
  it("public profile stays public, e-mail only when show_email_publicly", async () => {
    await asApp(null, async () => {
      const rows = await q("select * from public.get_public_profile('pub0326')");
      expect(rows).toHaveLength(1);
      expect(rows[0]!["forwarding_email"]).toBeNull();
    });
  });

  it("private and banned profiles give no row to others or anonymous", async () => {
    for (const caller of [null, MEMBER]) {
      await asApp(caller, async () => {
        expect(await q("select * from public.get_public_profile('priv0326')")).toEqual([]);
        expect(await q("select * from public.get_public_profile('ban0326')")).toEqual([]);
      });
    }
  });

  it("owner and admin can still read the private profile", async () => {
    await asApp(PRIVATE, async () => {
      expect(await q("select * from public.get_public_profile('priv0326')")).toHaveLength(1);
    });
    await asApp(ADMIN, async () => {
      expect(await q("select * from public.get_public_profile('priv0326')")).toHaveLength(1);
    });
  });

  it("short link target only leaks when status is ok", async () => {
    await asApp(null, async () => {
      const ok = await q("select * from public.resolve_short_link('ok0326')");
      expect(ok[0]).toMatchObject({ status: "ok", target_url: "https://example.test/ok" });
      const off = await q("select * from public.resolve_short_link('off0326')");
      expect(off[0]).toMatchObject({ status: "disabled", target_url: null });
      const exp = await q("select * from public.resolve_short_link('exp0326')");
      expect(exp[0]).toMatchObject({ status: "expired", target_url: null });
    });
  });

  it("workspace team keeps its owner/admin binding marker", async () => {
    const rows = await q(`
      select pg_get_functiondef(p.oid) as def from pg_proc p
        join pg_namespace s on s.oid = p.pronamespace
       where s.nspname = 'public' and p.proname = 'rout_workspace_team'`);
    expect(rows).toHaveLength(1);
    expect(String(rows[0]!["def"])).toContain("rout_workspace_role");
  });
});
