// @vitest-environment node
/**
 * End-to-end proof of the S1/S2 session layer against real Better Auth
 * 1.7.30 on PGlite, wired exactly like neon-kysely.server.ts wires the
 * gateway: every compiled query passes planSessionQuery first.
 *
 * Proves: the database never holds a usable token, sign-in/getSession/
 * listSessions/revoke/sign-out keep working, refresh rotates the token,
 * the rotated-out token works inside its grace window and revokes the
 * whole session when it comes back after it.
 */
import { PGlite } from "@electric-sql/pglite";
import {
  PostgresAdapter,
  PostgresIntrospector,
  PostgresQueryCompiler,
  type CompiledQuery,
  type DatabaseConnection,
  type Dialect,
  type Driver,
  type Kysely,
} from "kysely";
import { betterAuth } from "better-auth";
import { magicLink } from "better-auth/plugins/magic-link";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { planSessionQuery } from "./session-token-adapter";
import { isStoredSessionToken } from "./session-token-hash";

let db: PGlite;
let auth: ReturnType<typeof betterAuth>;
let magicUrl = "";

class TestConnection implements DatabaseConnection {
  async executeQuery<R>(compiled: CompiledQuery) {
    const plan = await planSessionQuery(compiled.sql, compiled.parameters, { rotation: true });
    const r = await db.query(
      plan?.sql ?? compiled.sql,
      (plan?.parameters ?? [...compiled.parameters]) as never[],
    );
    let rows = r.rows as Record<string, unknown>[];
    if (plan) {
      const mapped = plan.mapRows(rows);
      rows = mapped.rows;
      if (mapped.reuseSessionId) {
        await db.query("delete from neon_auth.session where id = $1", [mapped.reuseSessionId]);
      }
    }
    return { rows: rows as R[], numAffectedRows: BigInt(r.affectedRows ?? 0) };
  }
  async *streamQuery(): AsyncIterableIterator<never> {
    throw new Error("streaming_unsupported");
  }
}
class TestDriver implements Driver {
  async init() {}
  async acquireConnection() {
    return new TestConnection();
  }
  async beginTransaction() {}
  async commitTransaction() {}
  async rollbackTransaction() {}
  async releaseConnection() {}
  async destroy() {}
}
const dialect: Dialect = {
  createAdapter: () => new PostgresAdapter(),
  createDriver: () => new TestDriver(),
  createQueryCompiler: () => new PostgresQueryCompiler(),
  createIntrospector: (d: Kysely<unknown>) => new PostgresIntrospector(d),
};

function sessionCookie(res: Response): string {
  const raw = res.headers.get("set-cookie") ?? "";
  const match = /(__Secure-|__Host-)?better-auth\.session_token=([^;]+)/.exec(raw);
  if (!match) throw new Error(`no session cookie in: ${raw.slice(0, 120)}`);
  return `${match[1] ?? ""}better-auth.session_token=${match[2]}`;
}
const rawTokenOf = (cookie: string) => decodeURIComponent(cookie.split("=")[1]!).split(".")[0]!;

beforeAll(async () => {
  db = new PGlite();
  await db.exec(`
    create schema neon_auth;
    create table neon_auth."user" (id uuid primary key, name text, email text unique, "emailVerified" boolean, image text, "createdAt" timestamptz, "updatedAt" timestamptz, role text, banned boolean, "banReason" text, "banExpires" timestamptz, "twoFactorEnabled" boolean);
    create table neon_auth.session (id uuid primary key, "expiresAt" timestamptz, token text unique, "createdAt" timestamptz, "updatedAt" timestamptz, "ipAddress" text, "userAgent" text, "userId" uuid, "impersonatedBy" text, "activeOrganizationId" text, absolute_expires_at timestamptz, prev_token_hash text, token_rotated_at timestamptz);
    create table neon_auth.account (id uuid primary key, "accountId" text, "providerId" text, "userId" uuid, "accessToken" text, "refreshToken" text, "idToken" text, "accessTokenExpiresAt" timestamptz, "refreshTokenExpiresAt" timestamptz, scope text, password text, "createdAt" timestamptz, "updatedAt" timestamptz);
    create table neon_auth.verification (id uuid primary key, identifier text, value text, "expiresAt" timestamptz, "createdAt" timestamptz, "updatedAt" timestamptz);
  `);
  auth = betterAuth({
    secret: "test-secret-for-session-hardening-0123456789",
    baseURL: "https://rout.be",
    basePath: "/api/auth",
    database: { dialect, type: "postgres", transaction: false },
    user: { modelName: "neon_auth.user" },
    session: {
      modelName: "neon_auth.session",
      expiresIn: 604_800,
      updateAge: 3_600,
      freshAge: 3_600,
    },
    account: { modelName: "neon_auth.account", encryptOAuthTokens: true },
    verification: { modelName: "neon_auth.verification", storeIdentifier: "hashed" },
    emailAndPassword: { enabled: true },
    advanced: { database: { generateId: () => crypto.randomUUID() } },
    plugins: [
      magicLink({
        sendMagicLink: async ({ url }: { url: string }) => {
          magicUrl = url;
        },
      }),
    ],
  }) as never;
}, 240_000);

afterAll(async () => {
  await db.close();
});

describe("session hardening against real Better Auth", () => {
  it("stores only the hash, keeps sign-in working, lists hashes, revokes by listed token", async () => {
    const up = await auth.api.signUpEmail({
      body: { email: "a@rout.be", password: "correct horse battery staple", name: "A" },
      asResponse: true,
    });
    expect(up.status).toBe(200);
    const cookie = sessionCookie(up);
    const raw = rawTokenOf(cookie);

    const stored = (await db.query<{ token: string }>("select token from neon_auth.session")).rows;
    expect(stored).toHaveLength(1);
    expect(isStoredSessionToken(stored[0]!.token)).toBe(true);
    expect(stored[0]!.token).not.toContain(raw);

    const headers = new Headers({ cookie });
    const session = await auth.api.getSession({ headers });
    expect(session?.user.email).toBe("a@rout.be");
    expect(session?.session.token).toBe(raw);

    const list = await auth.api.listSessions({ headers });
    expect(list).toHaveLength(1);
    expect(isStoredSessionToken(list[0]!.token)).toBe(true);

    // A second session, revoked through the token the list showed.
    const in2 = await auth.api.signInEmail({
      body: { email: "a@rout.be", password: "correct horse battery staple" },
      asResponse: true,
    });
    const cookie2 = sessionCookie(in2);
    const list2 = await auth.api.listSessions({ headers: new Headers({ cookie: cookie2 }) });
    expect(list2).toHaveLength(2);
    // Revoke the first session through the hash the list showed for it.
    await auth.api.revokeSession({
      headers: new Headers({ cookie: cookie2 }),
      body: { token: list[0]!.token },
    });
    expect(await auth.api.getSession({ headers })).toBeNull();
    expect(
      (await auth.api.getSession({ headers: new Headers({ cookie: cookie2 }) }))?.user.email,
    ).toBe("a@rout.be");
  }, 120_000);

  it("rotates on refresh, tolerates the old token in grace, revokes on reuse after grace", async () => {
    const signIn = await auth.api.signInEmail({
      body: { email: "a@rout.be", password: "correct horse battery staple" },
      asResponse: true,
    });
    const oldCookie = sessionCookie(signIn);
    const oldRaw = rawTokenOf(oldCookie);
    // Age the session past updateAge so getSession refreshes (and rotates).
    await db.query(
      `update neon_auth.session set "expiresAt" = now() + interval '1 day' where token = (select token from neon_auth.session order by "createdAt" desc limit 1)`,
    );
    const refreshed = await auth.api.getSession({
      headers: new Headers({ cookie: oldCookie }),
      asResponse: true,
    });
    expect(refreshed.status).toBe(200);
    const newCookie = sessionCookie(refreshed);
    const newRaw = rawTokenOf(newCookie);
    expect(newRaw).not.toBe(oldRaw);

    const rows = (
      await db.query<{ token: string; prev_token_hash: string }>(
        "select token, prev_token_hash from neon_auth.session where prev_token_hash is not null",
      )
    ).rows;
    expect(rows).toHaveLength(1);
    expect(isStoredSessionToken(rows[0]!.token)).toBe(true);
    expect(isStoredSessionToken(rows[0]!.prev_token_hash)).toBe(true);

    // In-flight request with the old cookie still resolves inside grace.
    expect(
      (await auth.api.getSession({ headers: new Headers({ cookie: oldCookie }) }))?.user.email,
    ).toBe("a@rout.be");
    expect(
      (await auth.api.getSession({ headers: new Headers({ cookie: newCookie }) }))?.user.email,
    ).toBe("a@rout.be");

    // After the grace window the old token is reuse: session revoked whole.
    await db.query(
      "update neon_auth.session set token_rotated_at = now() - interval '1 hour' where prev_token_hash is not null",
    );
    expect(await auth.api.getSession({ headers: new Headers({ cookie: oldCookie }) })).toBeNull();
    expect(await auth.api.getSession({ headers: new Headers({ cookie: newCookie }) })).toBeNull();
  }, 120_000);

  it("magic-link identifiers are hashed at rest and still verify", async () => {
    await db.query(`update neon_auth."user" set "emailVerified" = true`);
    const api = auth.api as unknown as {
      signInMagicLink: (o: { headers: Headers; body: { email: string } }) => Promise<unknown>;
    };
    await api.signInMagicLink({ headers: new Headers(), body: { email: "a@rout.be" } });
    const token = new URL(magicUrl).searchParams.get("token")!;
    const rows = (
      await db.query<{ identifier: string }>("select identifier from neon_auth.verification")
    ).rows;
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.every((r) => !r.identifier.includes(token))).toBe(true);
    const verify = await auth.handler(
      new Request(`https://rout.be/api/auth/magic-link/verify?token=${token}&callbackURL=/`),
    );
    expect(verify.status).toBe(302);
    expect(sessionCookie(verify)).toContain("session_token=");
  }, 120_000);
});
