// @vitest-environment node
/**
 * S2 adapter layer: the exact SQL shapes Better Auth 1.7.30 emits against
 * neon_auth.session (captured from a live PGlite probe) must be rewritten so
 * only sha256: digests reach Postgres, rows map back only where the raw
 * token was presented, rotation/reuse behaves, and unknown shapes refuse.
 */
import { describe, expect, it } from "vitest";
import { planSessionQuery, UnrecognisedSessionQueryError } from "./session-token-adapter";
import { hashSessionToken, isStoredSessionToken } from "./session-token-hash";

const RAW = "NMGT8mKU8R5FyCipORZZEuL7KW6U4x5h";
const INSERT =
  'insert into "neon_auth"."session" ("expiresAt", "token", "createdAt", "updatedAt", "ipAddress", "userAgent", "userId", "id") values ($1, $2, $3, $4, $5, $6, $7, $8) returning *';
const SELECT_TOKEN =
  'select "primary".* from (select * from "neon_auth"."session" where "neon_auth"."session"."token" = $1) as "primary"';
const SELECT_USER =
  'select "primary".* from (select * from "neon_auth"."session" where "neon_auth"."session"."userId" = $1 limit $2) as "primary"';
const UPDATE_REFRESH =
  'update "neon_auth"."session" set "expiresAt" = $1, "updatedAt" = $2 where "neon_auth"."session"."token" = $3 returning *';
const DELETE_TOKEN = 'delete from "neon_auth"."session" where "neon_auth"."session"."token" = $1';
const DELETE_IN =
  'delete from "neon_auth"."session" where "neon_auth"."session"."token" in ($1, $2)';

describe("session token hash layer", () => {
  it("hashes the insert parameter and maps the returning row back to raw", async () => {
    const plan = await planSessionQuery(
      INSERT,
      [new Date(), RAW, new Date(), new Date(), "", "", "u", "s"],
      { rotation: false },
    );
    expect(plan).not.toBeNull();
    expect(plan!.parameters[1]).toBe(await hashSessionToken(RAW));
    expect(isStoredSessionToken(plan!.parameters[1])).toBe(true);
    const { rows, reuseSessionId } = plan!.mapRows([
      { id: "s", token: plan!.parameters[1] as string },
    ]);
    expect(rows[0]!["token"]).toBe(RAW);
    expect(reuseSessionId).toBeNull();
  });

  it("hashes token lookups; a listed (stored) token passes through for revoke", async () => {
    const plan = await planSessionQuery(SELECT_TOKEN, [RAW], { rotation: false });
    expect(plan!.parameters[0]).toBe(await hashSessionToken(RAW));
    const stored = await hashSessionToken(RAW);
    const revoke = await planSessionQuery(DELETE_TOKEN, [stored], { rotation: false });
    expect(revoke!.parameters[0]).toBe(stored);
  });

  it("hashes every token in an IN list", async () => {
    const plan = await planSessionQuery(DELETE_IN, [RAW, "otherRawToken0123456789abcd"], {
      rotation: false,
    });
    expect(plan!.parameters.every((p) => isStoredSessionToken(p))).toBe(true);
  });

  it("leaves list-by-user rows in stored form and strips internal columns", async () => {
    const stored = await hashSessionToken(RAW);
    const plan = await planSessionQuery(SELECT_USER, ["user-id", 100], { rotation: true });
    const { rows } = plan!.mapRows([
      {
        id: "s",
        token: stored,
        prev_token_hash: stored,
        token_rotated_at: new Date(),
        absolute_expires_at: new Date(),
      },
    ]);
    expect(rows[0]!["token"]).toBe(stored);
    expect(rows[0]).not.toHaveProperty("prev_token_hash");
    expect(rows[0]).not.toHaveProperty("absolute_expires_at");
  });

  it("passes non-session queries through untouched", async () => {
    expect(
      await planSessionQuery('select * from "neon_auth"."user" where "id" = $1', ["x"], {
        rotation: true,
      }),
    ).toBeNull();
  });

  it("refuses unrecognised session SQL instead of leaking a raw token", async () => {
    await expect(
      planSessionQuery('select * from "neon_auth"."session" where "ipAddress" = $1', ["1.2.3.4"], {
        rotation: false,
      }),
    ).rejects.toBeInstanceOf(UnrecognisedSessionQueryError);
    await expect(
      planSessionQuery('insert into "neon_auth"."session" ("id") values ($1) returning *', ["s"], {
        rotation: false,
      }),
    ).rejects.toBeInstanceOf(UnrecognisedSessionQueryError);
    await expect(planSessionQuery(SELECT_TOKEN, [42], { rotation: false })).rejects.toBeInstanceOf(
      UnrecognisedSessionQueryError,
    );
  });
});

describe("token rotation", () => {
  it("rotates on refresh: new hash stored, prev kept, cookie row carries new raw", async () => {
    const plan = await planSessionQuery(UPDATE_REFRESH, [new Date(), new Date(), RAW], {
      rotation: true,
    });
    expect(plan!.sql).toContain('"prev_token_hash" = "token"');
    expect(plan!.sql).toContain('"token_rotated_at" = pg_catalog.now()');
    const freshStored = plan!.parameters[3] as string;
    expect(isStoredSessionToken(freshStored)).toBe(true);
    expect(freshStored).not.toBe(await hashSessionToken(RAW));
    const { rows } = plan!.mapRows([{ id: "s", token: freshStored }]);
    expect(rows[0]!["token"]).not.toBe(freshStored);
    expect(isStoredSessionToken(rows[0]!["token"])).toBe(false);
  });

  it("does not rotate when hardening is off", async () => {
    const plan = await planSessionQuery(UPDATE_REFRESH, [new Date(), new Date(), RAW], {
      rotation: false,
    });
    expect(plan!.sql).toBe(UPDATE_REFRESH);
    expect(plan!.parameters).toHaveLength(3);
  });

  it("accepts the previous token inside the grace window", async () => {
    const now = Date.now();
    const plan = await planSessionQuery(SELECT_TOKEN, [RAW], { rotation: true, nowMs: now });
    expect(plan!.sql).toContain('"prev_token_hash" = $1');
    const currentStored = await hashSessionToken("rotatedToken0123456789abcdefg");
    const { rows, reuseSessionId } = plan!.mapRows([
      {
        id: "s",
        token: currentStored,
        prev_token_hash: await hashSessionToken(RAW),
        token_rotated_at: new Date(now - 60_000),
      },
    ]);
    expect(reuseSessionId).toBeNull();
    expect(rows[0]!["token"]).toBe(RAW);
  });

  it("flags reuse after the grace window and returns no session", async () => {
    const now = Date.now();
    const plan = await planSessionQuery(SELECT_TOKEN, [RAW], { rotation: true, nowMs: now });
    const { rows, reuseSessionId } = plan!.mapRows([
      {
        id: "session-1",
        token: await hashSessionToken("rotatedToken0123456789abcdefg"),
        prev_token_hash: await hashSessionToken(RAW),
        token_rotated_at: new Date(now - 3_600_000),
      },
    ]);
    expect(reuseSessionId).toBe("session-1");
    expect(rows).toEqual([]);
  });

  it("write paths only match the previous token inside the grace window", async () => {
    const plan = await planSessionQuery(DELETE_TOKEN, [RAW], { rotation: true });
    expect(plan!.sql).toContain("token_rotated_at");
    expect(plan!.sql).toContain("make_interval(secs => 300)");
  });
});
