// @vitest-environment node
/**
 * db/0338 over the real SQL (PGlite): the login_code kind accepts the
 * 8-character Crockford code (and a legacy 6-digit code during
 * rollout), the fediverse kind keeps its 6-digit shape, single-use
 * and the 5-wrong-tries burn are unchanged. Nothing touches Neon;
 * the migration is prepared, not applied.
 */
import { PGlite } from "@electric-sql/pglite";
import { crockfordSupportedByProbeOutcome } from "@/lib/login-code-format";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

let db: PGlite;
const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const KEY = sha("member@example.be");
const LINK = "https://rout.be/api/auth/magic-link/verify?" + new URLSearchParams({ token: "ci-token-value" });

async function seedLoginCode(code: string): Promise<void> {
  await db.query(
    `insert into public.login_codes (email_hash, code_hash, link, expires_at, attempts)
     values ($1, $2, $3, now() + interval '15 minutes', 0)`,
    [KEY, sha(`${KEY}:${code}`), LINK],
  );
}

async function verify(kind: string, key: string, code: string) {
  const rows = (
    await db.query<{ outcome: string; payload: string | null; attempts_left: number | null }>(
      `select * from public.rout_stateless_otp_verify($1, $2, $3)`,
      [kind, key, code],
    )
  ).rows;
  return rows[0]!;
}

beforeAll(async () => {
  db = new PGlite();
  await db.exec(`
    create role rout_app;
    create table public.login_codes (id bigserial primary key, email_hash text not null,
      code_hash text not null, link text not null, expires_at timestamptz not null,
      created_at timestamptz not null default now(), attempts int not null default 0);
    create table public.fediverse_email_otp (pending_key text primary key, email text not null,
      code_hash text not null, attempts int not null default 0, locked_until timestamptz,
      expires_at timestamptz not null, created_at timestamptz not null default now());
  `);
  await db.exec(readFileSync(new URL("../../db/0338_login_code_crockford.sql", import.meta.url), "utf8"));
}, 30_000);
afterAll(async () => db?.close());

describe("db/0338 login-code Crockford shape", () => {
  it("redeems an 8-character Crockford code exactly once", async () => {
    await seedLoginCode("ABCD2345");
    const ok = await verify("login_code", KEY, "ABCD2345");
    expect(ok.outcome).toBe("ok");
    expect(ok.payload).toBe(LINK);
    const again = await verify("login_code", KEY, "ABCD2345");
    expect(again.outcome).not.toBe("ok");
    expect(again.payload).toBeNull();
  });

  it("still redeems a legacy 6-digit code during rollout", async () => {
    await seedLoginCode("123456");
    expect((await verify("login_code", KEY, "123456")).outcome).toBe("ok");
  });

  it("refuses malformed shapes without touching the stored code", async () => {
    await seedLoginCode("WXYZ6789");
    for (const bad of ["WXYZ678", "WXYZ67899", "WXYZ-6789", "wxyz6789", "WXYZ678U", ""]) {
      expect((await verify("login_code", KEY, bad)).outcome).toBe("wrong");
    }
    // None of those counted as attempts: the real code still redeems.
    expect((await verify("login_code", KEY, "WXYZ6789")).outcome).toBe("ok");
  });

  it("five wrong codes still burn the code", async () => {
    await seedLoginCode("HJKMNPQR");
    for (let i = 0; i < 4; i++) {
      expect((await verify("login_code", KEY, "00000000")).outcome).toBe("wrong");
    }
    expect((await verify("login_code", KEY, "00000000")).outcome).toBe("locked");
    expect((await verify("login_code", KEY, "HJKMNPQR")).outcome).not.toBe("ok");
  });

  it("fediverse kind keeps the 6-digit shape", async () => {
    const pending = sha("pending-login");
    const email = "member@example.be";
    await db.query(
      `insert into public.fediverse_email_otp (pending_key, email, code_hash, expires_at)
       values ($1, $2, $3, now() + interval '10 minutes')`,
      [pending, email, sha(`${pending}|${email}|654321`)],
    );
    // An 8-character code is malformed for this kind, even a plausible one.
    expect((await verify("fediverse", pending, "ABCD2345")).outcome).toBe("wrong");
    const ok = await verify("fediverse", pending, "654321");
    expect(ok.outcome).toBe("ok");
    expect(ok.payload).toBe(email);
  });
});

describe("db/0338 gate probe (code deployed before the migration)", () => {
  it("probe outcome flips wrong -> missing exactly when 0338 lands, with no side effects", async () => {
    const fresh = new PGlite();
    try {
      await fresh.exec(`
        create role rout_app;
        create table public.login_codes (id bigserial primary key, email_hash text not null,
          code_hash text not null, link text not null, expires_at timestamptz not null,
          created_at timestamptz not null default now(), attempts int not null default 0);
        create table public.fediverse_email_otp (pending_key text primary key, email text not null,
          code_hash text not null, attempts int not null default 0, locked_until timestamptz,
          expires_at timestamptz not null, created_at timestamptz not null default now());
      `);
      const sql0338 = readFileSync(
        new URL("../../db/0338_login_code_crockford.sql", import.meta.url),
        "utf8",
      );
      // Pre-0338 function: identical body, legacy 6-digit shape only.
      // Function replacer: a plain string replacement would treat
      // the regex's trailing $' as "insert the rest of the file".
      const pre0338 = sql0338.replace(
        "'^([0-9A-HJKMNP-TV-Z]{8}|[0-9]{6})$'",
        () => "'^[0-9]{6}$'",
      );
      expect(pre0338).not.toBe(sql0338);
      const probeKey = sha("rout:login-code:0338-probe");
      const probe = async () =>
        (
          await fresh.query<{ outcome: string }>(
            `select * from public.rout_stateless_otp_verify('login_code', $1, 'ABCD2345')`,
            [probeKey],
          )
        ).rows[0]!.outcome;

      await fresh.exec(pre0338);
      // Shape refused: issuance must stay legacy, and a legacy code
      // issued in that window still redeems after the migration.
      expect(crockfordSupportedByProbeOutcome(await probe())).toBe(false);
      await fresh.query(
        `insert into public.login_codes (email_hash, code_hash, link, expires_at, attempts)
         values ($1, $2, $3, now() + interval '15 minutes', 0)`,
        [KEY, sha(`${KEY}:123456`), LINK],
      );

      await fresh.exec(sql0338);
      expect(crockfordSupportedByProbeOutcome(await probe())).toBe(true);
      const legacy = (
        await fresh.query<{ outcome: string; payload: string | null }>(
          `select * from public.rout_stateless_otp_verify('login_code', $1, '123456')`,
          [KEY],
        )
      ).rows[0]!;
      expect(legacy.outcome).toBe("ok");
      expect(legacy.payload).toBe(LINK);
      // The probes stored and consumed nothing.
      const rows = (
        await fresh.query<{ n: number }>(`select count(*)::int as n from public.login_codes`)
      ).rows[0]!;
      expect(rows.n).toBe(0);
    } finally {
      await fresh.close();
    }
  }, 30_000);
});
