import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { SESSION_ABSOLUTE_MAX_AGE_SEC, SESSION_MAX_AGE_SEC, SESSION_REFRESH_AFTER_SEC, clampSessionExpiryMs, sessionAbsoluteExpiryMs } from "./session-policy";

describe("session policy", () => {
  it("keeps a session 90 days", () => expect(SESSION_MAX_AGE_SEC).toBe(7_776_000));
  it("slides the end forward once the session is older than 24 hours", () => expect(SESSION_REFRESH_AFTER_SEC).toBe(86_400));
  it("caps a session absolutely at 90 days from creation (M6)", () => {
    expect(SESSION_ABSOLUTE_MAX_AGE_SEC).toBe(7_776_000);
    const created = Date.UTC(2026, 0, 1);
    expect(sessionAbsoluteExpiryMs(created)).toBe(created + 90 * 86_400_000);
    // A sliding refresh near the cap may not push past it.
    expect(clampSessionExpiryMs(created, created + 200 * 86_400_000)).toBe(created + 90 * 86_400_000);
    expect(clampSessionExpiryMs(created, created + 10 * 86_400_000)).toBe(created + 10 * 86_400_000);
  });
  it("is enforced by the database trigger in db/0306", () => {
    const sql = readFileSync(join(__dirname, "..", "..", "..", "db", "0306_session_absolute_cap_oidc_ttl.sql"), "utf8");
    expect(sql).toMatch(/absolute_expires_at/);
    expect(sql).toMatch(/least\(new\."expiresAt", new\.absolute_expires_at\)/);
    expect(sql).toMatch(/new\.absolute_expires_at := old\.absolute_expires_at/);
  });
  it("is the policy Better Auth is configured with", () => {
    const src = readFileSync(join(__dirname, "..", "better-auth.server.ts"), "utf8");
    expect(src).toMatch(/expiresIn: SESSION_MAX_AGE_SEC,\s*updateAge: SESSION_REFRESH_AFTER_SEC/);
  });
});
