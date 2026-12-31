// @vitest-environment node
/**
 * db/0335 zero-IP rate limit + hard second-factor lockout.
 *
 * Negative brute-force proof first: 20 wrong TOTP guesses through the
 * real auth gateway against a real replay of db/ (PGlite) may reach
 * the Better Auth verifier at most 5 times; the rest are
 * refused before the verifier, the challenge rows are invalidated,
 * an exponential per-account cooldown starts, and the client address
 * used for the ephemeral sketch appears in no database row and no log
 * line. Only the Better Auth handler itself is stubbed at its boundary
 * (it counts reaches and always answers "wrong code"); gateway,
 * lockout SQL and migration are the real code. The gateway burst is
 * sequential here because concurrent dynamic imports duplicate the
 * mocked module graph under vitest; the parallel race itself is
 * proven against real PostgreSQL in the pg18 integration probe
 * (20 parallel reserves, exactly 5 allowed) and at SQL level below.
 */
import { createHash, createHmac } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const SECRET = "s".repeat(40);
const USER = "03350000-0000-4000-8000-000000000001";
const CHALLENGE = "2fa-lockouttestchallenge";
const CLIENT_IP = "203.0.113.7";

const state = vi.hoisted(() => ({
  secret: "s".repeat(40),
  verifierReaches: 0,
  verifierStatus: 401,
  query: null as null | ((text: string, params: unknown[]) => Promise<Record<string, unknown>[]>),
}));

vi.mock("@/shared/platform/neon", () => ({
  hasDatabase: () => true,
  sql: vi.fn(async (strings: TemplateStringsArray, ...values: unknown[]) => {
    if (!state.query) throw new Error("test database not ready");
    const text = strings.reduce(
      (acc, part, i) => acc + part + (i < values.length ? `$${i + 1}` : ""),
      "",
    );
    return state.query(text, values);
  }),
}));
vi.mock("@/lib/better-auth.server", () => ({
  createRoutAuth: vi.fn(() => ({
    api: { getSession: async () => null },
    handler: async () => {
      state.verifierReaches++;
      return Response.json({ code: "INVALID_CODE" }, { status: state.verifierStatus });
    },
  })),
  isProviderConfigured: () => false,
  missingProviderKeys: () => [],
  resolveAuthSecret: () => ({ secret: state.secret }),
}));

let handleAuthRequest: typeof import("@/routes/api_.auth.$").handleAuthRequest;

/** Better Auth stored verification identifier: base64url(sha256(id)), no pad. */
const storedId = (id: string) => createHash("sha256").update(id).digest("base64url");
const signedCookie = (value: string) =>
  `__Host-better-auth.two_factor=${encodeURIComponent(
    `${value}.${createHmac("sha256", SECRET).update(value).digest("base64")}`,
  )}`;

let db: PGlite;
const logLines: string[] = [];

async function seedChallenge() {
  await db.query(`delete from neon_auth.verification where value = $1`, [USER]);
  for (const id of [CHALLENGE, `2fa-attempts-${CHALLENGE}`]) {
    await db.query(
      `insert into neon_auth.verification (id, identifier, value, "expiresAt", "createdAt", "updatedAt")
       values (gen_random_uuid(), $1, $2, now() + interval '10 minutes', now(), now())`,
      [storedId(id), id === CHALLENGE ? USER : "0"],
    );
  }
}

function verifyTotp(ip: string = CLIENT_IP) {
  return handleAuthRequest({
    request: new Request("http://localhost/api/auth/two-factor/verify-totp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        cookie: signedCookie(CHALLENGE),
        "x-real-ip": ip,
      },
      body: JSON.stringify({ code: "000000" }),
    }),
  });
}

beforeAll(async () => {
  ({ handleAuthRequest } = await import("@/routes/api_.auth.$"));
  db = await replayDb(() => true);
  state.query = async (text, params) =>
    (await db.query(text, params as never[])).rows as Record<string, unknown>[];
  await db.query(
    `insert into neon_auth."user" (id, name, email, "emailVerified", "createdAt", "updatedAt")
     values ($1, 'lockout', 'lockout@example.test', true, now(), now())`,
    [USER],
  );
  for (const level of ["info", "warn", "error"] as const) {
    vi.spyOn(console, level).mockImplementation((...args: unknown[]) => {
      logLines.push(args.map((a) => (typeof a === "string" ? a : JSON.stringify(a))).join(" "));
    });
  }
}, 600_000);

afterAll(async () => {
  vi.restoreAllMocks();
  await db?.close();
});

describe("db/0335 hard TOTP lockout (gateway brute force)", () => {
  it("20 wrong guesses reach the verifier at most 5 times, then challenge invalid + cooldown", async () => {
    await seedChallenge();
    state.verifierReaches = 0;
    state.verifierStatus = 401;
    const responses: Response[] = [];
    for (let i = 0; i < 20; i++) responses.push(await verifyTotp());
    const statuses = responses.map((r) => r.status);
    expect(state.verifierReaches).toBe(5);
    // Guesses 6-20 never reach the verifier: uniform 401 once the
    // challenge is burned (429 is reserved for a live challenge
    // during cooldown, asserted below).
    expect(statuses.slice(5).every((s) => s === 401 || s === 429)).toBe(true);
    // Challenge invalidated in the database, not only refused at the edge.
    const rows = (await db.query(
      `select count(*)::int as n from neon_auth.verification where value = $1`,
      [USER],
    )) as {
      rows: { n: number }[];
    };
    expect(rows.rows[0]!.n).toBe(0);
    // Per-account cooldown is armed.
    const lock = (await db.query(
      `select failures, lockouts, locked_until > now() as locked from public.auth_attempt_lockout
        where subject = $1 and factor = 'totp'`,
      [USER],
    )) as { rows: { failures: number; lockouts: number; locked: boolean }[] };
    expect(lock.rows[0]).toMatchObject({ failures: 5, lockouts: 1, locked: true });
    // A fresh challenge during cooldown is refused before the verifier.
    await seedChallenge();
    const before = state.verifierReaches;
    const res = await verifyTotp();
    expect(res.status).toBe(429);
    expect(state.verifierReaches).toBe(before);
  });

  it("cooldown doubles on the next lockout and success resets the account", async () => {
    // Expire the first cooldown; five fresh failures lock again, longer.
    await db.query(
      `update public.auth_attempt_lockout set locked_until = now() - interval '1 second'
        where subject = $1 and factor = 'totp'`,
      [USER],
    );
    await seedChallenge();
    state.verifierStatus = 401;
    // Source rotation must not reset the per-account budget.
    for (let i = 0; i < 5; i++) await verifyTotp("198.51.100.9");
    const lock = (await db.query(
      `select lockouts, extract(epoch from (locked_until - now()))::int as retry
         from public.auth_attempt_lockout where subject = $1 and factor = 'totp'`,
      [USER],
    )) as { rows: { lockouts: number; retry: number }[] };
    expect(lock.rows[0]!.lockouts).toBe(2);
    expect(lock.rows[0]!.retry).toBeGreaterThan(90); // ~120 s, not ~60 s
    // After expiry a correct code succeeds and clears the whole budget.
    await db.query(
      `update public.auth_attempt_lockout set locked_until = now() - interval '1 second'
        where subject = $1 and factor = 'totp'`,
      [USER],
    );
    await seedChallenge();
    state.verifierStatus = 200;
    const res = await verifyTotp("192.0.2.44");
    expect(res.status).toBe(200);
    const after = (await db.query(
      `select count(*)::int as n from public.auth_attempt_lockout where subject = $1 and factor = 'totp'`,
      [USER],
    )) as { rows: { n: number }[] };
    expect(after.rows[0]!.n).toBe(0);
  });

  it("20 parallel reserves allow exactly 5 (atomic, race-proof)", async () => {
    const subject = createHash("sha256").update("parallel@example.test").digest("hex");
    const results = await Promise.all(
      Array.from(
        { length: 20 },
        () =>
          db.query(`select public.rout_auth_lockout('reserve', 'mail', $1, null, null) as r`, [
            subject,
          ]) as Promise<{
            rows: { r: { allowed: boolean } }[];
          }>,
      ),
    );
    expect(results.filter((r) => r.rows[0]!.r.allowed).length).toBe(5);
  });

  it("mail-code factor locks per mailbox hash with the same budget", async () => {
    const mailbox = createHash("sha256").update("victim@example.test").digest("hex");
    const call = (action: string) =>
      db.query(`select public.rout_auth_lockout($1, 'mail', $2, null, null) as r`, [
        action,
        mailbox,
      ]) as Promise<{
        rows: { r: { allowed: boolean; locked: boolean; retry_after: number } }[];
      }>;
    for (let i = 0; i < 5; i++) {
      expect((await call("reserve")).rows[0]!.r.allowed).toBe(true);
      await call("failure");
    }
    const blocked = (await call("reserve")).rows[0]!.r;
    expect(blocked.allowed).toBe(false);
    expect(blocked.locked).toBe(true);
    expect(blocked.retry_after).toBeGreaterThan(0);
  });

  it("no raw client address in lockout rows or logs (zero-IP)", async () => {
    const dump = (await db.query(
      `select coalesce(string_agg(subject || factor || coalesce(challenge_hash, ''), ' '), '') as s
         from public.auth_attempt_lockout`,
    )) as { rows: { s: string }[] };
    expect(dump.rows[0]!.s).not.toContain(CLIENT_IP);
    for (const ip of [CLIENT_IP, "198.51.100.9", "192.0.2.44"]) {
      expect(dump.rows[0]!.s).not.toContain(ip);
      expect(logLines.join("\n")).not.toContain(ip);
    }
    const cols = (await db.query(
      `select column_name from information_schema.columns
        where table_schema = 'public' and table_name = 'auth_attempt_lockout'`,
    )) as { rows: { column_name: string }[] };
    expect(cols.rows.map((r) => r.column_name).join(",")).not.toMatch(/ip/i);
  });
});
