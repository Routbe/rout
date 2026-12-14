import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  SESSION_ABSOLUTE_MAX_AGE_SEC,
  SESSION_FRESH_AGE_SEC,
  SESSION_MAX_AGE_SEC,
  SESSION_REFRESH_AFTER_SEC,
  TRUST_DEVICE_MAX_AGE_SEC,
  clampSessionExpiryMs,
  sessionAbsoluteExpiryMs,
  sessionPastAbsoluteCap,
} from "./session-policy";

describe("session policy (S1)", () => {
  it("idles out after 7 days, never 90", () => expect(SESSION_MAX_AGE_SEC).toBe(604_800));
  it("slides and rotates after 1 hour of use", () => expect(SESSION_REFRESH_AFTER_SEC).toBe(3_600));
  it("caps a session absolutely at 30 days from creation", () => {
    expect(SESSION_ABSOLUTE_MAX_AGE_SEC).toBe(2_592_000);
    const created = Date.UTC(2026, 0, 1);
    expect(sessionAbsoluteExpiryMs(created)).toBe(created + 30 * 86_400_000);
    // A sliding refresh near the cap may not push past it.
    expect(clampSessionExpiryMs(created, created + 200 * 86_400_000)).toBe(
      created + 30 * 86_400_000,
    );
    expect(clampSessionExpiryMs(created, created + 10 * 86_400_000)).toBe(
      created + 10 * 86_400_000,
    );
    expect(sessionPastAbsoluteCap(created, created + 30 * 86_400_000 - 1)).toBe(false);
    expect(sessionPastAbsoluteCap(created, created + 30 * 86_400_000)).toBe(true);
  });
  it("pins freshAge and trusted-device age explicitly (audit S3/S4)", () => {
    expect(SESSION_FRESH_AGE_SEC).toBe(3_600);
    expect(TRUST_DEVICE_MAX_AGE_SEC).toBe(2_592_000);
  });
  it("is enforced by the database trigger, tightened in db/0331", () => {
    const sql = readFileSync(
      join(__dirname, "..", "..", "..", "db", "0331_session_binding_token_hash.sql"),
      "utf8",
    );
    expect(sql).toMatch(/absolute_expires_at/);
    expect(sql).toMatch(/interval '30 days'/);
    expect(sql).toMatch(/least\(new\."expiresAt", new\.absolute_expires_at\)/);
    expect(sql).toMatch(/new\.absolute_expires_at := old\.absolute_expires_at/);
    // No usable token survives the migration, and the form is pinned.
    expect(sql).toMatch(/session_token_stored_form/);
    expect(sql).toMatch(/digest\(token, 'sha256'\)/);
    // Backfill ordering (dry-run bug 2026-12-14): the immutable db/0306
    // trigger is disabled before the re-anchor UPDATEs and recreated
    // after them, with the fail-closed cap assertion in between; the
    // behavioural proof is session-binding-0331.test.ts.
    const disable = sql.indexOf("disable trigger rout_session_absolute_cap");
    const backfill = sql.indexOf("absolute_expires_at - interval '60 days'");
    const assertion = sql.indexOf("session cap backfill left a row past creation + 30 days");
    const recreate = sql.indexOf("create trigger rout_session_absolute_cap");
    expect(disable).toBeGreaterThan(-1);
    expect(disable).toBeLessThan(backfill);
    expect(backfill).toBeLessThan(assertion);
    expect(assertion).toBeLessThan(recreate);
    expect(sql).toMatch(/tgenabled = 'O'/);
  });
  it("is the policy Better Auth is configured with", () => {
    const src = readFileSync(join(__dirname, "..", "better-auth.server.ts"), "utf8");
    expect(src).toMatch(
      /expiresIn: SESSION_MAX_AGE_SEC,\s*\n\s*updateAge: SESSION_REFRESH_AFTER_SEC/,
    );
    expect(src).toMatch(/freshAge: SESSION_FRESH_AGE_SEC/);
    expect(src).toMatch(/trustDeviceMaxAge: TRUST_DEVICE_MAX_AGE_SEC/);
    // S2: provider tokens encrypted, verification identifiers hashed.
    expect(src).toMatch(/encryptOAuthTokens: true/);
    expect(src).toMatch(/storeIdentifier: "hashed"/);
  });
});
