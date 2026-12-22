// @vitest-environment node
/**
 * Better Auth 1.7.30 `reserveVerificationValue` (magic-link verify for a
 * member whose e-mail is not verified yet) derives a deterministic
 * verification id with `encodeDeterministicId`. That helper only formats a
 * UUID when `advanced.database.generateId === "uuid"`; ROUT passes a
 * function (passkey/twoFactor ids are text and need generated ids), so the
 * reserve insert carried a base64url id into the uuid primary key of
 * neon_auth.verification and Postgres refused it: magic-link verify 500
 * for every passkey-signup member who had not proven their e-mail yet
 * (live repro 2026-12-22, test account). The dialect layer rewrites such
 * ids to a deterministic UUID shape so insert and duplicate-check agree.
 */
import { describe, expect, it } from "vitest";
import { planVerificationQuery } from "./verification-id-adapter";

const RESERVE_ID = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcdE"; // base64url digest shape
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const INSERT =
  'insert into "neon_auth"."verification" ("id", "identifier", "value", "expiresAt", "createdAt", "updatedAt") values ($1, $2, $3, $4, $5, $6) returning *';
const SELECT_ID =
  'select "primary".* from (select * from "neon_auth"."verification" where "neon_auth"."verification"."id" = $1) as "primary"';
const SELECT_IDENTIFIER =
  'select "primary".* from (select * from "neon_auth"."verification" where "neon_auth"."verification"."identifier" = $1) as "primary"';
const DELETE_IDENTIFIER =
  'delete from "neon_auth"."verification" where "neon_auth"."verification"."identifier" = $1';

describe("verification id uuid layer", () => {
  it("rewrites a base64url reserve id on insert to a deterministic uuid", async () => {
    const plan = await planVerificationQuery(INSERT, [RESERVE_ID, "ident", "v", new Date(), new Date(), new Date()]);
    expect(plan).not.toBeNull();
    expect(plan!.parameters[0]).toMatch(UUID);
    expect(plan!.parameters[1]).toBe("ident");
    const again = await planVerificationQuery(INSERT, [RESERVE_ID, "ident", "v", new Date(), new Date(), new Date()]);
    expect(again!.parameters[0]).toBe(plan!.parameters[0]);
  });

  it("rewrites the duplicate-check lookup to the same uuid", async () => {
    const insert = await planVerificationQuery(INSERT, [RESERVE_ID, "i", "v", new Date(), new Date(), new Date()]);
    const select = await planVerificationQuery(SELECT_ID, [RESERVE_ID]);
    expect(select!.parameters[0]).toBe(insert!.parameters[0]);
  });

  it("leaves uuid ids and identifier queries untouched", async () => {
    const id = "00000000-0000-4000-8000-0000000000aa";
    expect(await planVerificationQuery(INSERT, [id, "i", "v", new Date(), new Date(), new Date()])).toBeNull();
    expect(await planVerificationQuery(SELECT_IDENTIFIER, ["some-identifier"])).toBeNull();
    expect(await planVerificationQuery(DELETE_IDENTIFIER, ["some-identifier"])).toBeNull();
  });

  it("ignores other tables", async () => {
    const sql = 'insert into "neon_auth"."session" ("id", "token") values ($1, $2) returning *';
    expect(await planVerificationQuery(sql, [RESERVE_ID, "t"])).toBeNull();
  });
});
