// @vitest-environment node
/**
 * db/0329 over the real SQL (PGlite): registration TTL (180 days,
 * sliding on use), the 5000-row global cap backstop, and the
 * system-or-admin guard on both get and put.
 */
import { PGlite } from "@electric-sql/pglite";
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

let db: PGlite;
type Row = Record<string, unknown>;
const q = async (sql: string, params: unknown[] = []): Promise<Row[]> =>
  (await db.query<Row>(sql, params)).rows;

beforeAll(async () => {
  db = new PGlite();
  await db.exec(`
    create role rout_app;
    create table public.mastodon_app_registrations (
      instance text not null, redirect_uri text not null,
      client_id text not null, client_secret text not null,
      created_at timestamptz not null default now(),
      updated_at timestamptz not null default now(),
      primary key (instance, redirect_uri));
    create function public.rout_current_user_id() returns uuid
      language sql stable as $$ select nullif(current_setting('rout.test_user', true), '')::uuid $$;
    create function public.rout_caller_is_admin() returns boolean
      language sql stable as $$ select false $$;
  `);
  await db.exec(readFileSync(new URL("../../db/0329_mastodon_registration_bounds.sql", import.meta.url), "utf8"));
}, 30_000);
afterAll(async () => db?.close());

describe("db/0329 mastodon registration bounds", () => {
  it("put/get round-trips and a second put keeps the original", async () => {
    expect((await q("select public.rout_mastodon_app_put('mastodon.social', 'https://rout.be/cb', 'cid', 'csecret') as ok"))[0]!["ok"]).toBe(true);
    expect((await q("select public.rout_mastodon_app_put('mastodon.social', 'https://rout.be/cb', 'other', 'other') as ok"))[0]!["ok"]).toBe(false);
    expect(await q("select * from public.rout_mastodon_app_get('mastodon.social', 'https://rout.be/cb')"))
      .toEqual([{ client_id: "cid", client_secret: "csecret" }]);
  });

  it("an unused registration expires after 180 days and is purged on put", async () => {
    await q("insert into public.mastodon_app_registrations values ('stale.example', 'https://rout.be/cb', 'old', 'old', now() - interval '200 days', now() - interval '200 days')");
    expect(await q("select * from public.rout_mastodon_app_get('stale.example', 'https://rout.be/cb')")).toEqual([]);
    await q("select public.rout_mastodon_app_put('fresh.example', 'https://rout.be/cb', 'cid2', 'csecret2')");
    expect(await q("select instance from public.mastodon_app_registrations where instance = 'stale.example'")).toEqual([]);
  });

  it("get touches updated_at so active registrations never lapse", async () => {
    await q("update public.mastodon_app_registrations set updated_at = now() - interval '179 days' where instance = 'mastodon.social'");
    expect(await q("select * from public.rout_mastodon_app_get('mastodon.social', 'https://rout.be/cb')")).toHaveLength(1);
    const rows = await q("select updated_at > now() - interval '1 minute' as fresh from public.mastodon_app_registrations where instance = 'mastodon.social'");
    expect(rows[0]!["fresh"]).toBe(true);
  });

  it("a signed-in non-admin caller is refused on get and put", async () => {
    await db.exec("set rout.test_user = '00000000-0000-4000-8000-000000000001'");
    try {
      await expect(q("select * from public.rout_mastodon_app_get('mastodon.social', 'https://rout.be/cb')")).rejects.toThrow(/42501|system or admin/);
      await expect(q("select public.rout_mastodon_app_put('evil.example', 'https://rout.be/cb', 'a', 'b')")).rejects.toThrow(/42501|system or admin/);
    } finally {
      await db.exec("reset rout.test_user");
    }
  });

  it("the global cap refuses new pairs past 5000 live registrations", async () => {
    await q(`insert into public.mastodon_app_registrations (instance, redirect_uri, client_id, client_secret)
             select 'bulk-' || g || '.example', 'https://rout.be/cb', 'cid', 'csecret'
               from generate_series(1, 5000) g
             on conflict do nothing`);
    expect((await q("select public.rout_mastodon_app_put('one-too-many.example', 'https://rout.be/cb', 'a', 'b') as ok"))[0]!["ok"]).toBe(false);
    // Existing pairs still read fine at the cap.
    expect(await q("select * from public.rout_mastodon_app_get('mastodon.social', 'https://rout.be/cb')")).toHaveLength(1);
  });
});
