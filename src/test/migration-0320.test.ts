// @vitest-environment node
/**
 * db/0320 on an offline replay of db/: device-flow lifecycle
 * (pending -> slow_down -> approved -> consumed exactly once, denied,
 * expired), member-only decisions, private_key_jwt registration shape
 * checks in the database, assertion-jti single use, and the pairwise
 * sector lock for dynamic clients. Never touches Neon.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const MEMBER = "00000000-0000-4000-8000-000000032001";
const CLIENT = "https://agent.example/client.json";
const JWK = {
  keys: [
    {
      kty: "OKP",
      crv: "Ed25519",
      x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      kid: "key-1",
    },
  ],
};

let db: PGlite;
beforeAll(async () => {
  db = await replayDb(() => true);
  await db.exec(`
    insert into public.users (id, email) values
      ('${MEMBER}', 'member-0320@example.test')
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

const registerV2 = (authMethod: string, jwks: unknown) =>
  db.query<{ ok: boolean }>(
    `select public.rout_oauth_client_register_dynamic_v2(
       'cimd', $1, 'Example Agent', null, null,
       array['https://agent.example/cb'], array['openid','assets:write'],
       $1, $2, $3::jsonb) as ok`,
    [CLIENT, authMethod, jwks === null ? null : JSON.stringify(jwks)],
  );

describe("db/0320 agent lane phase 3", () => {
  it("registers a private_key_jwt CIMD client with a locked pairwise sector", async () => {
    await asApp(
      null,
      async () => {
        expect((await registerV2("private_key_jwt", JWK)).rows[0]?.ok).toBe(true);
      },
      true,
    );
    const row = (
      await db.query(
        "select token_endpoint_auth_method, sector_id, jwks from public.oauth_clients where client_id = $1",
        [CLIENT],
      )
    ).rows[0] as Record<string, unknown>;
    expect(row["token_endpoint_auth_method"]).toBe("private_key_jwt");
    expect(row["sector_id"]).toBe("agent.example");
    expect(row["jwks"]).toEqual(JWK);
  });

  it("the database refuses private keys, unknown methods and jwks on public clients", async () => {
    await asApp(null, async () => {
      const withPrivate = { keys: [{ ...JWK.keys[0], d: "secret" }] };
      expect((await registerV2("private_key_jwt", withPrivate)).rows[0]?.ok).toBe(false);
      expect((await registerV2("client_secret_post", null)).rows[0]?.ok).toBe(false);
      expect((await registerV2("none", JWK)).rows[0]?.ok).toBe(false);
      expect((await registerV2("private_key_jwt", null)).rows[0]?.ok).toBe(false);
    });
  });

  it("device lifecycle: pending, slow_down, member approval, consumed exactly once", async () => {
    const deviceHash = "d".repeat(43);
    const userHash = "u".repeat(43);
    await asApp(
      null,
      async () => {
        const created = await db.query<{ ok: boolean }>(
          "select public.rout_oauth_device_create($1,$2,$3,array['openid','assets:write'],'https://rout.be/api/mcp',600,5) as ok",
          [deviceHash, userHash, CLIENT],
        );
        expect(created.rows[0]?.ok).toBe(true);
        const poll = () =>
          db.query<{ result: string; interval_seconds: number }>(
            "select result, interval_seconds from public.rout_oauth_device_poll($1,$2)",
            [deviceHash, CLIENT],
          );
        expect((await poll()).rows[0]?.result).toBe("authorization_pending");
        const slow = (await poll()).rows[0];
        expect(slow?.result).toBe("slow_down");
        expect(slow?.interval_seconds).toBe(10);
      },
      true,
    );

    // Decisions need a member context; the approver is that member.
    await expect(
      asApp(null, () =>
        db.query("select * from public.rout_oauth_device_decide($1,true)", [userHash]),
      ),
    ).rejects.toThrow();
    await asApp(
      MEMBER,
      async () => {
        const lookup = await db.query<{ status: string; client_id: string }>(
          "select status, client_id from public.rout_oauth_device_lookup($1)",
          [userHash],
        );
        expect(lookup.rows[0]).toMatchObject({ status: "pending", client_id: CLIENT });
        const decided = await db.query<{ result: string }>(
          "select result from public.rout_oauth_device_decide($1,true)",
          [userHash],
        );
        expect(decided.rows[0]?.result).toBe("approved");
        // A decision is final.
        const again = await db.query<{ result: string }>(
          "select result from public.rout_oauth_device_decide($1,false)",
          [userHash],
        );
        expect(again.rows[0]?.result).toBe("invalid");
      },
      true,
    );

    await db.exec(
      "update public.oauth_device_authorizations set last_poll_at = now() - interval '1 minute'",
    );
    await asApp(
      null,
      async () => {
        const ok = await db.query<{ result: string; user_id: string; scopes: string[] }>(
          "select result, user_id, scopes from public.rout_oauth_device_poll($1,$2)",
          [deviceHash, CLIENT],
        );
        expect(ok.rows[0]).toMatchObject({ result: "ok", user_id: MEMBER });
        expect(ok.rows[0]?.scopes).toContain("assets:write");
        const replay = await db.query<{ result: string }>(
          "select result from public.rout_oauth_device_poll($1,$2)",
          [deviceHash, CLIENT],
        );
        expect(replay.rows[0]?.result).toBe("invalid_grant");
        const wrongClient = await db.query<{ result: string }>(
          "select result from public.rout_oauth_device_poll($1,'https://other.example/c.json')",
          [deviceHash],
        );
        expect(wrongClient.rows[0]?.result).toBe("invalid_grant");
      },
      true,
    );
  });

  it("denied and expired device codes answer access_denied / expired_token", async () => {
    await asApp(
      null,
      async () => {
        await db.query(
          "select public.rout_oauth_device_create($1,$2,$3,array['openid','assets:write'],'https://rout.be/api/agent',600,5)",
          ["e".repeat(43), "v".repeat(43), CLIENT],
        );
      },
      true,
    );
    await asApp(
      MEMBER,
      async () => {
        const decided = await db.query<{ result: string }>(
          "select result from public.rout_oauth_device_decide($1,false)",
          ["v".repeat(43)],
        );
        expect(decided.rows[0]?.result).toBe("denied");
      },
      true,
    );
    await asApp(
      null,
      async () => {
        const denied = await db.query<{ result: string }>(
          "select result from public.rout_oauth_device_poll($1,$2)",
          ["e".repeat(43), CLIENT],
        );
        expect(denied.rows[0]?.result).toBe("access_denied");
      },
      true,
    );
    await db.query(
      "update public.oauth_device_authorizations set expires_at = now() - interval '1 second' where device_code_hash = $1",
      ["e".repeat(43)],
    );
    await asApp(null, async () => {
      const expired = await db.query<{ result: string }>(
        "select result from public.rout_oauth_device_poll($1,$2)",
        ["e".repeat(43), CLIENT],
      );
      expect(expired.rows[0]?.result).toBe("expired_token");
    });
  });

  it("non-class-1 scopes and unknown clients cannot create device codes", async () => {
    await asApp(null, async () => {
      const badScope = await db.query<{ ok: boolean }>(
        "select public.rout_oauth_device_create($1,$2,$3,array['openid','email'],'https://rout.be/api/mcp',600,5) as ok",
        ["f".repeat(43), "w".repeat(43), CLIENT],
      );
      expect(badScope.rows[0]?.ok).toBe(false);
      const badClient = await db.query<{ ok: boolean }>(
        "select public.rout_oauth_device_create($1,$2,'https://nope.example/c.json',array['openid'],'https://rout.be/api/mcp',600,5) as ok",
        ["g".repeat(43), "x".repeat(43)],
      );
      expect(badClient.rows[0]?.ok).toBe(false);
    });
  });

  it("assertion jti claims are single-use per client", async () => {
    await asApp(
      null,
      async () => {
        const claim = () =>
          db.query<{ ok: boolean }>(
            "select public.rout_oauth_assertion_jti_claim($1,$2,300) as ok",
            [CLIENT, "j".repeat(43)],
          );
        expect((await claim()).rows[0]?.ok).toBe(true);
        expect((await claim()).rows[0]?.ok).toBe(false);
      },
      true,
    );
  });
});
