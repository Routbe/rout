// @vitest-environment node
/**
 * db/0331 on a minimal PGlite schema: existing raw session tokens are
 * hashed in place and the stored form is pinned, the absolute cap drops
 * to 30 days, provider tokens are nulled, verification is emptied, and
 * the session-binding definers enforce their caller rule. The full
 * replay + snapshot match is migration-replay.test.ts.
 */
import { PGlite } from "@electric-sql/pglite";
import { pgcrypto } from "@electric-sql/pglite/contrib/pgcrypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const AUTH_USER = "10000000-0000-4000-8000-0000000000b1";
const MEMBER = "00000000-0000-4000-8000-0000000000b1";
const STRANGER = "00000000-0000-4000-8000-0000000000c9";
const SESSION = "20000000-0000-4000-8000-0000000000b1";
const RAW_TOKEN = "rawSessionToken0123456789abcdefg";

let db: PGlite;
const as = async (userId: string | null, sql: string, params: unknown[] = []) => {
  await db.query("select set_config('rout.current_user_id', $1, false)", [userId ?? ""]);
  return db.query(sql, params as never[]);
};

beforeAll(async () => {
  db = new PGlite({ extensions: { pgcrypto } });
  await db.exec(`
    create extension if not exists pgcrypto;
    create role rout_app nologin;
    create schema neon_auth;
    create table public.users (id uuid primary key, auth_user_id uuid, user_metadata jsonb);
    create function public.rout_current_user_id() returns uuid language sql stable as
      $$ select nullif(current_setting('rout.current_user_id', true), '')::uuid $$;
    create function public.rout_caller_is_admin() returns boolean language sql stable as $$ select false $$;
    create table neon_auth.session (
      id uuid primary key, "expiresAt" timestamptz not null, token text not null unique,
      "createdAt" timestamptz not null, "updatedAt" timestamptz, "ipAddress" text,
      "userAgent" text, "userId" uuid not null, absolute_expires_at timestamptz);
    create table neon_auth.account (
      id uuid primary key, "userId" uuid, "accessToken" text, "refreshToken" text,
      "idToken" text, "accessTokenExpiresAt" timestamptz, "refreshTokenExpiresAt" timestamptz,
      password text);
    create table neon_auth.verification (id uuid primary key, identifier text, value text, "expiresAt" timestamptz);
    insert into public.users values ('${MEMBER}', '${AUTH_USER}', '{}');
    insert into neon_auth.session values (
      '${SESSION}', now() + interval '80 days', '${RAW_TOKEN}',
      now() - interval '10 days', now(), '203.0.113.7', 'UA', '${AUTH_USER}',
      now() + interval '80 days');
    insert into neon_auth.account values (
      '30000000-0000-4000-8000-0000000000b1', '${AUTH_USER}',
      'raw-access', 'raw-refresh', 'raw-id', now(), now(), 'pw-hash');
    insert into neon_auth.verification values (
      '40000000-0000-4000-8000-0000000000b1', 'magic-link:rawtoken', '{}', now());
  `);
  const sql = readFileSync(
    join(__dirname, "..", "..", "db", "0331_session_binding_token_hash.sql"),
    "utf8",
  );
  await db.exec(sql);
}, 240_000);

afterAll(async () => {
  await db.close();
});

describe("db/0331 session binding + token hash", () => {
  it("hashes the existing raw token in place and pins the stored form", async () => {
    const rows = (await db.query<{ token: string }>("select token from neon_auth.session")).rows;
    expect(rows[0]!.token).toMatch(/^sha256:[A-Za-z0-9_-]{43}$/);
    expect(rows[0]!.token).not.toContain(RAW_TOKEN);
    await expect(
      db.query(
        `insert into neon_auth.session (id, "expiresAt", token, "createdAt", "userId")
         values ('20000000-0000-4000-8000-0000000000b2', now(), 'anotherRawToken0123456789abcde', now(), '${AUTH_USER}')`,
      ),
    ).rejects.toThrow();
  });

  it("re-anchors the absolute cap to creation + 30 days and clamps expiry", async () => {
    const rows = (
      await db.query<{ days: number; clamped: boolean }>(
        `select extract(epoch from (absolute_expires_at - "createdAt")) / 86400 as days,
              "expiresAt" <= absolute_expires_at as clamped
         from neon_auth.session where id = '${SESSION}'`,
      )
    ).rows;
    expect(Number(rows[0]!.days)).toBeCloseTo(30, 5);
    expect(rows[0]!.clamped).toBe(true);
  });

  it("nulls provider tokens, keeps the password hash, empties verification", async () => {
    const account = (await db.query<Record<string, unknown>>("select * from neon_auth.account"))
      .rows[0]!;
    expect(account["accessToken"]).toBeNull();
    expect(account["refreshToken"]).toBeNull();
    expect(account["idToken"]).toBeNull();
    expect(account["password"]).toBe("pw-hash");
    expect((await db.query("select 1 from neon_auth.verification")).rows).toHaveLength(0);
  });

  it("binding table is deny-by-default: RLS on, no rout_app table rights", async () => {
    const rows = (
      await db.query<{ rls: boolean; can_select: boolean }>(
        `select relrowsecurity as rls,
              has_table_privilege('rout_app', 'public.session_bindings', 'select') as can_select
         from pg_class where oid = 'public.session_bindings'::regclass`,
      )
    ).rows;
    expect(rows[0]!.rls).toBe(true);
    expect(rows[0]!.can_select).toBe(false);
  });

  it("owner can write and read the anchor; a stranger is refused 42501", async () => {
    const write = await as(
      MEMBER,
      "select public.rout_session_binding_write($1::uuid, $2, $3, $4, $5, $6) as ok",
      [SESSION, "a".repeat(64), "chrome/macos", "soft", false, true],
    );
    expect((write.rows[0] as { ok: boolean }).ok).toBe(true);
    const read = await as(MEMBER, "select * from public.rout_session_binding_read($1::uuid)", [
      SESSION,
    ]);
    const row = read.rows[0] as Record<string, unknown>;
    expect(row["anchor_ua_family"]).toBe("chrome/macos");
    expect(row["drift_state"]).toBe("soft");
    expect(row["notified_at"]).not.toBeNull();
    expect(row["absolute_expires_at"]).not.toBeNull();
    await expect(
      as(STRANGER, "select * from public.rout_session_binding_read($1::uuid)", [SESSION]),
    ).rejects.toThrow(/42501|session owner only/);
    await expect(
      as(STRANGER, "select public.rout_session_binding_write($1::uuid, $2, $3, $4, $5, $6)", [
        SESSION,
        null,
        "firefox/windows",
        "ok",
        true,
        false,
      ]),
    ).rejects.toThrow(/42501|session owner only/);
  });

  it("re-anchor replaces the anchor; invalid drift state is refused", async () => {
    await as(MEMBER, "select public.rout_session_binding_write($1::uuid, $2, $3, $4, $5, $6)", [
      SESSION,
      "b".repeat(64),
      "safari/ios",
      "ok",
      true,
      false,
    ]);
    const read = await as(MEMBER, "select * from public.rout_session_binding_read($1::uuid)", [
      SESSION,
    ]);
    const row = read.rows[0] as Record<string, unknown>;
    expect(row["anchor_ua_family"]).toBe("safari/ios");
    expect(row["drift_state"]).toBe("ok");
    expect(row["notified_at"]).toBeNull();
    await expect(
      as(MEMBER, "select public.rout_session_binding_write($1::uuid, $2, $3, $4, $5, $6)", [
        SESSION,
        null,
        "safari/ios",
        "bogus",
        false,
        false,
      ]),
    ).rejects.toThrow();
  });
});
