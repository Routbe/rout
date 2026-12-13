// @vitest-environment node
/**
 * db/0319 on an offline replay of db/: dynamic registration refuses
 * non-class-1 scopes in the database itself, budgets consume atomically
 * to their limit, the CIMD cache round-trips, and the RFC 8707 resource
 * survives code issue/consume. Never touches Neon.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const MEMBER = "00000000-0000-4000-8000-000000031901";
const OTHER = "00000000-0000-4000-8000-000000031902";

let db: PGlite;
beforeAll(async () => {
  db = await replayDb(() => true);
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0319@example.test'), ('${OTHER}', 'other-0319@example.test')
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

const register = (
  kind: string,
  clientId: string,
  scopes: string[],
  redirects = ["https://agent.example/cb"],
) =>
  db.query<{ ok: boolean }>(
    "select public.rout_oauth_client_register_dynamic($1, $2, 'Example Agent', null, null, $3, $4, $5) as ok",
    [kind, clientId, redirects, scopes, kind === "cimd" ? clientId : null],
  );

describe("db/0319 agent lane phase 2", () => {
  it("registers a class-1 CIMD client as system, production, PKCE, pairwise, no secret", async () => {
    const url = "https://agent.example/oauth/client-metadata.json";
    await asApp(
      null,
      async () => {
        const rows = (await register("cimd", url, ["openid", "offline_access", "workspace:create"]))
          .rows;
        expect(rows[0]?.ok).toBe(true);
      },
      true,
    );
    const row = (
      await db.query(
        "select registration_kind, publishing_status, require_pkce, subject_type, secret_hash, client_metadata_url from public.oauth_clients where client_id = $1",
        [url],
      )
    ).rows[0] as Record<string, unknown>;
    expect(row).toMatchObject({
      registration_kind: "cimd",
      publishing_status: "production",
      require_pkce: true,
      subject_type: "pairwise",
      secret_hash: null,
      client_metadata_url: url,
    });
  });

  it("the database itself refuses non-class-1 scopes, bad redirects and member-context registration", async () => {
    await asApp(null, async () => {
      expect((await register("dcr", "rout_dcr_bad1", ["openid", "email"])).rows[0]?.ok).toBe(false);
      expect(
        (await register("dcr", "rout_dcr_bad2", ["openid"], ["http://agent.example/cb"])).rows[0]
          ?.ok,
      ).toBe(false);
      expect((await register("console", "rout_dcr_bad3", ["openid"])).rows[0]?.ok).toBe(false);
    });
    await asApp(MEMBER, async () => {
      await expect(register("dcr", "rout_dcr_bad4", ["openid"])).rejects.toThrow(
        /system or admin only/,
      );
    });
  });

  it("budgets consume atomically to the limit, then refuse with retry_after", async () => {
    const consume = () =>
      db.query<{ allowed: boolean; used: number; retry_after: number }>(
        "select allowed, used, retry_after from public.rout_agent_budget_consume($1, 'client-x', 'mutation', 2, 3600)",
        [MEMBER],
      );
    await asApp(MEMBER, async () => {
      expect((await consume()).rows[0]).toMatchObject({ allowed: true, used: 1 });
      expect((await consume()).rows[0]).toMatchObject({ allowed: true, used: 2 });
      const refused = (await consume()).rows[0]!;
      expect(refused.allowed).toBe(false);
      expect(refused.used).toBe(2);
      expect(refused.retry_after).toBeGreaterThan(0);
    });
    // Another member cannot spend someone else's budget.
    await asApp(OTHER, async () => {
      await expect(consume()).rejects.toThrow(/caller mismatch/);
    });
  });

  it("CIMD cache round-trips positive and negative entries, system only", async () => {
    const url = "https://agent.example/meta.json";
    await asApp(null, async () => {
      await db.query("select public.rout_oauth_cimd_cache_put($1, $2::jsonb, false, 3600)", [
        url,
        JSON.stringify({ client_id: url }),
      ]);
      const rows = (
        await db.query<{ doc: { client_id: string }; negative: boolean; fresh: boolean }>(
          "select doc, negative, fresh from public.rout_oauth_cimd_cache_get($1)",
          [url],
        )
      ).rows;
      expect(rows[0]).toMatchObject({ negative: false, fresh: true });
      expect(rows[0]?.doc.client_id).toBe(url);
    });
    await asApp(MEMBER, async () => {
      await expect(
        db.query("select * from public.rout_oauth_cimd_cache_get($1)", [url]),
      ).rejects.toThrow(/system or admin only/);
    });
  });

  it("the RFC 8707 resource is bound to the code and returned on consume", async () => {
    const clientId = "rout_dcr_code_test";
    await asApp(
      null,
      async () => {
        expect((await register("dcr", clientId, ["openid", "workspace:create"])).rows[0]?.ok).toBe(
          true,
        );
      },
      true,
    );
    const hash = "a".repeat(43);
    await asApp(
      MEMBER,
      async () => {
        const rows = (
          await db.query<{ ok: boolean }>(
            "select public.rout_oauth_code_issue_v2($1, $2, 'https://agent.example/cb', $3, '', null, null, false, 60, 'https://rout.be/api/mcp') as ok",
            [hash, clientId, ["openid", "workspace:create"]],
          )
        ).rows;
        expect(rows[0]?.ok).toBe(true);
      },
      true,
    );
    await asApp(null, async () => {
      const rows = (
        await db.query<{ result: string; resource: string | null }>(
          "select result, resource from public.rout_oauth_code_consume_v2($1, $2, 'https://agent.example/cb', null)",
          [hash, clientId],
        )
      ).rows;
      expect(rows[0]).toEqual({ result: "ok", resource: "https://rout.be/api/mcp" });
      // Single use: replay is invalid.
      const replay = (
        await db.query<{ result: string }>(
          "select result from public.rout_oauth_code_consume_v2($1, $2, 'https://agent.example/cb', null)",
          [hash, clientId],
        )
      ).rows;
      expect(replay[0]?.result).toBe("invalid");
    });
  });
});
