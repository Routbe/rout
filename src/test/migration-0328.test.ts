// @vitest-environment node
/**
 * db/0328 per-client FAPI profile op een offline replay van db/:
 * bestaande clients blijven 'standard', een fapi2-rij eist
 * private_key_jwt + sleutels + PKCE + geen secret, en de app-rol kan
 * het profiel noch zetten noch downgraden. Raakt Neon nooit.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

const OWNER = "00000000-0000-4000-8000-000000032801";
let db: PGlite;
beforeAll(async () => {
  db = await replayDb(() => true);
  await db.exec(
    `insert into public.users (id, email) values ('${OWNER}', 'owner-0328@example.test')
     on conflict (id) do nothing;`,
  );
}, 600_000);
afterAll(async () => {
  await db?.close();
});

const JWKS = JSON.stringify({
  keys: [{ kty: "OKP", crv: "Ed25519", x: "a".repeat(43), kid: "k1" }],
});

async function insertClient(over: Record<string, string> = {}): Promise<void> {
  const row = {
    client_id: "'fapi-client-0328'",
    name: "'FAPI client'",
    redirect_uris: "array['https://app.example.com/cb']",
    scopes: "array['openid']",
    token_endpoint_auth_method: "'private_key_jwt'",
    jwks: `'${JWKS}'::jsonb`,
    require_pkce: "true",
    secret_hash: "null",
    security_profile: "'fapi2'",
    ...over,
  };
  await db.exec(
    `insert into public.oauth_clients (${Object.keys(row).join(",")})
     values (${Object.values(row).join(",")})
     on conflict (client_id) do nothing;`,
  );
}

async function asApp<T>(fn: () => Promise<T>): Promise<T> {
  await db.exec("begin; set local role rout_app;");
  await db.query("select set_config('rout.current_user_id', $1, true)", [OWNER]);
  try {
    const out = await fn();
    await db.exec("rollback;");
    return out;
  } catch (e) {
    await db.exec("rollback;").catch(() => undefined);
    throw e;
  }
}

describe("db/0328 FAPI client profile", () => {
  it("defaults existing and new standard clients to standard", async () => {
    await db.exec(
      `insert into public.oauth_clients (client_id, name, redirect_uris, scopes)
       values ('standard-0328', 'Standard', array['https://app.example.com/cb'], array['openid'])
       on conflict (client_id) do nothing;`,
    );
    const rows = await db.query<{ security_profile: string }>(
      "select security_profile from public.oauth_clients where client_id = 'standard-0328'",
    );
    expect(rows.rows[0]?.security_profile).toBe("standard");
  });

  it("accepts a consistent fapi2 registration", async () => {
    await insertClient();
    const rows = await db.query<{ security_profile: string }>(
      "select security_profile from public.oauth_clients where client_id = 'fapi-client-0328'",
    );
    expect(rows.rows[0]?.security_profile).toBe("fapi2");
  });

  it("makes an inconsistent fapi2 row unrepresentable", async () => {
    const bad: Record<string, string>[] = [
      { client_id: "'bad-0328-secret-method'", token_endpoint_auth_method: "'client_secret_post'" },
      { client_id: "'bad-0328-none-method'", token_endpoint_auth_method: "'none'" },
      { client_id: "'bad-0328-no-keys'", jwks: "null" },
      { client_id: "'bad-0328-empty-keys'", jwks: `'{"keys":[]}'::jsonb` },
      { client_id: "'bad-0328-no-pkce'", require_pkce: "false" },
      { client_id: "'bad-0328-secret'", secret_hash: "'hash'" },
      { client_id: "'bad-0328-profile'", security_profile: "'fapi'" },
    ];
    for (const over of bad) {
      await expect(insertClient(over), over.client_id).rejects.toThrow(/check|violates/i);
    }
  });

  it("blocks a CIMD-style downgrade of a fapi2 row", async () => {
    await insertClient();
    await expect(
      db.exec(
        `update public.oauth_clients
            set token_endpoint_auth_method = 'none', jwks = null
          where client_id = 'fapi-client-0328';`,
      ),
    ).rejects.toThrow(/check|violates/i);
    await expect(
      db.exec(
        `update public.oauth_clients set require_pkce = false
          where client_id = 'fapi-client-0328';`,
      ),
    ).rejects.toThrow(/check|violates/i);
  });

  it("rout_app cannot set or clear the profile; the operator can", async () => {
    await insertClient({ client_id: "'fapi-owned-0328'", owner_user_id: `'${OWNER}'` });
    await expect(
      asApp(() =>
        db.exec(
          `update public.oauth_clients set security_profile = 'standard'
            where client_id = 'fapi-owned-0328';`,
        ),
      ),
    ).rejects.toThrow(/operator-assigned/);
    await expect(
      asApp(() =>
        db.exec(
          `insert into public.oauth_clients
             (owner_user_id, client_id, name, redirect_uris, scopes,
              token_endpoint_auth_method, jwks, require_pkce, security_profile)
           values ('${OWNER}', 'app-made-fapi-0328', 'App made',
                   array['https://app.example.com/cb'], array['openid'],
                   'private_key_jwt', '${JWKS}'::jsonb, true, 'fapi2');`,
        ),
      ),
    ).rejects.toThrow(/operator-assigned|permission denied/);
    // Operator session (migration owner in this replay) still can.
    await db.exec(
      `update public.oauth_clients set security_profile = 'standard'
        where client_id = 'fapi-client-0328';`,
    );
    await db.exec(
      `update public.oauth_clients set security_profile = 'fapi2'
        where client_id = 'fapi-client-0328';`,
    );
  });

  it("client_get exposes the profile to app code without secrets", async () => {
    await insertClient();
    const rows = await db.query<{ c: Record<string, unknown> }>(
      "select public.rout_oauth_client_get('fapi-client-0328') as c",
    );
    expect(rows.rows[0]?.c["security_profile"]).toBe("fapi2");
    expect(rows.rows[0]?.c["secret_hash"]).toBeUndefined();
  });
});
