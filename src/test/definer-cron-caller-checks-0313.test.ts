// @vitest-environment node
/**
 * db/0313 on an offline replay of db/: the 11 cron/maintenance definers
 * refuse a signed-in non-admin context and keep working without context
 * (cron/system) and for an admin. Neon is not touched.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const MEMBER = "00000000-0000-4000-8000-0000000000e1";
const ADMIN = "00000000-0000-4000-8000-0000000000e2";
const CALLS: Array<[string, string]> = [
  [
    "rout_altcha_purge",
    "select public.rout_altcha_purge()"
  ],
  [
    "rout_audit_purge_expired",
    "select public.rout_audit_purge_expired()"
  ],
  [
    "rout_booking_release_expired",
    "select public.rout_booking_release_expired(500)"
  ],
  [
    "rout_purge_unclaimed_agent_workspaces",
    "select public.rout_purge_unclaimed_agent_workspaces()"
  ],
  [
    "rout_qa_maintenance",
    "select public.rout_qa_maintenance()"
  ],
  [
    "rout_security_code_purge",
    "select public.rout_security_code_purge()"
  ],
  [
    "rout_trust_maintenance",
    "select public.rout_trust_maintenance()"
  ],
  [
    "rout_alias_jobs_retry_failed",
    "select public.rout_alias_jobs_retry_failed()"
  ],
  [
    "rout_availability_claim_due",
    "select * from public.rout_availability_claim_due(1)"
  ],
  [
    "recovery_v4_expire_due",
    "select vault_enclave.recovery_v4_expire_due()"
  ],
  [
    "rout_vp_transfer_scan",
    "select public.rout_vp_transfer_scan()"
  ]
];

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0313@example.test'), ('${ADMIN}', 'admin-0313@example.test')
    on conflict (id) do nothing;
    insert into public.user_roles (user_id, role) values ('${ADMIN}', 'admin')
    on conflict do nothing;`);
}, 300_000);
afterAll(async () => { await db?.close(); });

/** Runs `fn` as rout_app with the given member context (null = cron/system). */
async function asApp<T>(caller: string | null, fn: () => Promise<T>): Promise<T> {
  await db.exec("begin; set local role rout_app;");
  try {
    if (caller) await db.query("select set_config('rout.current_user_id', $1, true)", [caller]);
    return await fn();
  } finally {
    await db.exec("rollback;");
  }
}

describe("db/0313 cron/maintenance caller-checks", () => {
  it("a signed-in non-admin is refused by all 11", async () => {
    for (const [name, sql] of CALLS) {
      await asApp(MEMBER, async () => {
        await expect(db.query(sql), name).rejects.toThrow(/system or admin only/);
      });
    }
  });

  it("cron/system (no context) still runs all 11", async () => {
    for (const [name, sql] of CALLS) {
      await asApp(null, async () => {
        await expect(db.query(sql), name).resolves.toBeDefined();
      });
    }
  });

  it("an admin context still runs all 11", async () => {
    for (const [name, sql] of CALLS) {
      await asApp(ADMIN, async () => {
        await expect(db.query(sql), name).resolves.toBeDefined();
      });
    }
  });
});
