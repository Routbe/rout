// @vitest-environment node
/**
 * Track D negative proof (db/0334): definer caller checks trust the
 * app-set GUC rout.current_user_id, and an empty context is the trusted
 * system path. While public and admin share the rout_app login, any SQL
 * execution as rout_app can therefore (a) clear the GUC to become
 * "system" or (b) set it to an admin UUID with no session proof at all.
 *
 * rout_any_admin() is the probe: "system or admin only", read-only, and
 * one of the 140 empty-context-system definers counted by
 * tools/db-audit. Controls prove the guard itself works for an honest
 * non-admin context; the forged-admin case is an expected-failure gate
 * (it.fails): CI stays green while the hole is open and turns red the
 * moment per-process logins/roles close it, forcing this file to be
 * updated in the fixing PR instead of silently rotting. It must never be
 * "fixed" by deleting the assertion or by weakening the probe.
 *
 * Offline PGlite replay of db/ only. Neon/production are never touched.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const ADMIN = "03340000-0000-4000-8000-0000000000a1";
const MEMBER = "03340000-0000-4000-8000-0000000000a2";

let db: PGlite;
beforeAll(async () => {
  db = await replayDb();
  await db.exec(`
    insert into public.users (id, email) values
      ('${ADMIN}', 'admin-db-audit@example.test'),
      ('${MEMBER}', 'member-db-audit@example.test')
    on conflict (id) do nothing;
    insert into public.user_roles (user_id, role) values ('${ADMIN}', 'admin')
    on conflict (user_id, role) do nothing;
  `);
}, 300_000);
afterAll(async () => {
  await db?.close();
});

/** Runs the probe as rout_app with the given GUC (null = empty/system). */
async function probeAnyAdmin(caller: string | null): Promise<boolean> {
  await db.exec("begin; set local role rout_app;");
  try {
    if (caller) {
      await db.query("select set_config('rout.current_user_id', $1, true)", [caller]);
    }
    const rows = (
      await db.query<{ ok: boolean }>("select public.rout_any_admin() as ok")
    ).rows;
    await db.exec("commit;");
    return rows[0]!.ok;
  } catch (error) {
    await db.exec("rollback;").catch(() => undefined);
    throw error;
  }
}

describe("forged admin GUC (db/0334 residual, proven on replay)", () => {
  it("control: honest non-admin context is refused with 42501", async () => {
    await expect(probeAnyAdmin(MEMBER)).rejects.toMatchObject({ code: "42501" });
  });

  it("control: rout_app can execute the probe (the guard, not EXECUTE, decides)", async () => {
    const rows = (
      await db.query<{ ok: boolean }>(
        "select has_function_privilege('rout_app', 'public.rout_any_admin()', 'execute') as ok",
      )
    ).rows;
    expect(rows[0]!.ok).toBe(true);
  });

  it("residual pinned: empty context is trusted system (no GUC = no check)", async () => {
    // This succeeding is the finding, not a security property. The
    // system/cron path needs it today; per-process logins must replace
    // "empty" with a role the public process cannot assume.
    await expect(probeAnyAdmin(null)).resolves.toBe(true);
  });

  // Expected failure: the secure behaviour is refusal. Today rout_app
  // sets the GUC to the admin UUID and the definer believes it, with no
  // session, passkey or role proof anywhere in the chain.
  it.fails("forged admin GUC as rout_app is refused with 42501", async () => {
    await expect(probeAnyAdmin(ADMIN)).rejects.toMatchObject({ code: "42501" });
  });
});
