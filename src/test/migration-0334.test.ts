// @vitest-environment node
/**
 * db/0334 zero-IP on an offline replay of db/: session addresses are
 * refused by CHECK, ledger ip_hash refuses new values while historical
 * rows are exempt (NOT VALID), the audit definer refuses ip_hash, the
 * rate-limit tables/functions are gone and QA maintenance still runs.
 * Raakt Neon nooit; de migratie is voorbereid, niet toegepast.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

let db: PGlite;
beforeAll(async () => {
  db = await replayDb(() => true);
}, 600_000);
afterAll(async () => {
  await db?.close();
});

const USER = "03340000-0000-4000-8000-000000000001";

describe("db/0334 zero-IP", () => {
  it("rate-limit storage is gone", async () => {
    const rows = (await db.query(
      `select to_regclass('public.rate_limits') as rl,
              to_regclass('public.upload_rate_limits') as url,
              to_regprocedure('public.rout_rate_limit_check_and_increment(text, integer)') as fn,
              to_regprocedure('public.rout_rate_limit_peek(text, integer)') as peek`,
    )) as { rows: Record<string, unknown>[] };
    expect(rows.rows[0]).toEqual({ rl: null, url: null, fn: null, peek: null });
  });

  it("session ipAddress is pinned to null", async () => {
    await db.query(
      `insert into neon_auth."user" (id, name, email, "emailVerified", "createdAt", "updatedAt")
       values ($1, 'zero-ip', 'zero-ip@example.test', true, now(), now())`,
      [USER],
    );
    await expect(
      db.query(
        `insert into neon_auth.session (id, "expiresAt", token, "createdAt", "updatedAt", "ipAddress", "userId")
         values (gen_random_uuid(), now() + interval '1 day', 'sha256:' || repeat('a', 43), now(), now(), '203.0.113.7', $1)`,
        [USER],
      ),
    ).rejects.toThrow(/session_ipaddress_always_null/);
    await db.query(
      `insert into neon_auth.session (id, "expiresAt", token, "createdAt", "updatedAt", "ipAddress", "userId")
       values (gen_random_uuid(), now() + interval '1 day', 'sha256:' || repeat('b', 43), now(), now(), null, $1)`,
      [USER],
    );
  });

  it("disclosure ledger refuses new ip_hash, accepts null", async () => {
    await db.query(`insert into public.users (id, email) values ($1, 'zero-ip@example.test')`, [USER]);
    await expect(
      db.query(
        `insert into public.identity_disclosure_logs (user_id, client_id, disclosed_scopes, ip_hash)
         values ($1, 'zero-ip-client', array['openid'], 'abcd1234')`,
        [USER],
      ),
    ).rejects.toThrow(/identity_disclosure_logs_ip_hash_always_null/);
    await db.query(
      `insert into public.identity_disclosure_logs (user_id, client_id, disclosed_scopes, ip_hash)
       values ($1, 'zero-ip-client', array['openid'], null)`,
      [USER],
    );
  });

  it("audit definer refuses ip_hash and writes null otherwise", async () => {
    await expect(
      db.query(`select public.rout_audit_write('zero_ip.probe', null, null, 'abcd1234', null, '{}'::jsonb)`),
    ).rejects.toThrow(/ip_hash is never stored/);
    await db.query(`select public.rout_audit_write('zero_ip.probe', null, null, null, null, '{}'::jsonb)`);
    const rows = (await db.query(
      `select ip_hash from public.security_audit_logs where event_type = 'zero_ip.probe'`,
    )) as { rows: { ip_hash: string | null }[] };
    expect(rows.rows).toEqual([{ ip_hash: null }]);
  });

  it("qa maintenance runs without rate_limits and keeps its shape", async () => {
    const rows = (await db.query(`select public.rout_qa_maintenance() as r`)) as {
      rows: { r: Record<string, unknown> }[];
    };
    expect(rows.rows[0]!.r["rateLimitsDeleted"]).toBe(0);
  });
});
