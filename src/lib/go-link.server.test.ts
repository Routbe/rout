import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  formatInviteProof,
  GO_LINK_LEGACY_SUNSET,
  parseInviteProof,
  signValueRaw,
  verifyValueRaw,
} from "./go-link.server";

const NEW_SECRET = "new-go-link-secret-0123456789abcdef";
const OLD_SECRET = "old-go-link-secret-0123456789abcdef";
const PAYLOAD = "i=https://example.com/ios\na=\nw=https://example.com";
const BEFORE_SUNSET = new Date("2027-06-01T00:00:00.000Z");
const AFTER_SUNSET = new Date("2028-01-01T00:00:00.000Z");

/** Exact pre-versioning signature format, as minted by the old code. */
function legacySig(secret: string, payload: string): string {
  return createHmac("sha256", `rout-go:${secret}`).update(payload).digest("base64url").slice(0, 32);
}

describe("go-link signing (v2, dedicated secret only)", () => {
  it("signs with a v2 version tag under GO_LINK_SECRET", () => {
    const sig = signValueRaw(PAYLOAD, { GO_LINK_SECRET: NEW_SECRET });
    expect(sig).toMatch(/^v2\.[A-Za-z0-9_-]{32}$/);
    expect(sig).toBe(`v2.${legacySig(NEW_SECRET, PAYLOAD)}`);
  });

  it("never signs with a fallback secret", () => {
    for (const name of ["APP_SESSION_SECRET", "BETTER_AUTH_SECRET", "DATABASE_URL"]) {
      expect(() => signValueRaw(PAYLOAD, { [name]: NEW_SECRET })).toThrow(/GO_LINK_SECRET/);
    }
    expect(() => signValueRaw(PAYLOAD, {})).toThrow(/GO_LINK_SECRET/);
  });

  it("refuses a missing or short GO_LINK_SECRET (fail closed)", () => {
    expect(() => signValueRaw(PAYLOAD, { GO_LINK_SECRET: "short" })).toThrow(/GO_LINK_SECRET/);
    expect(() => signValueRaw(PAYLOAD, { GO_LINK_SECRET: "" })).toThrow(/GO_LINK_SECRET/);
  });

  it("does not sign with GO_LINK_SECRET_PREVIOUS", () => {
    expect(() => signValueRaw(PAYLOAD, { GO_LINK_SECRET_PREVIOUS: OLD_SECRET })).toThrow(
      /GO_LINK_SECRET/,
    );
  });
});

describe("go-link verification (old + new)", () => {
  const rotated = {
    GO_LINK_SECRET: NEW_SECRET,
    GO_LINK_SECRET_PREVIOUS: OLD_SECRET,
  };

  it("verifies a new v2 signature under the current secret", () => {
    const sig = signValueRaw(PAYLOAD, rotated);
    expect(verifyValueRaw(PAYLOAD, sig, rotated, BEFORE_SUNSET)).toBe(true);
    // v2 keeps verifying after the legacy sunset.
    expect(verifyValueRaw(PAYLOAD, sig, rotated, AFTER_SUNSET)).toBe(true);
  });

  it("verifies an old untagged link under GO_LINK_SECRET_PREVIOUS after rotation", () => {
    const old = legacySig(OLD_SECRET, PAYLOAD);
    expect(verifyValueRaw(PAYLOAD, old, rotated, BEFORE_SUNSET)).toBe(true);
  });

  it("verifies an old untagged link under GO_LINK_SECRET before rotation", () => {
    const old = legacySig(OLD_SECRET, PAYLOAD);
    expect(verifyValueRaw(PAYLOAD, old, { GO_LINK_SECRET: OLD_SECRET }, BEFORE_SUNSET)).toBe(true);
  });

  it("rejects legacy signatures after the explicit sunset", () => {
    const old = legacySig(OLD_SECRET, PAYLOAD);
    expect(verifyValueRaw(PAYLOAD, old, rotated, AFTER_SUNSET)).toBe(false);
    const sunset = new Date(GO_LINK_LEGACY_SUNSET);
    expect(Number.isNaN(sunset.getTime())).toBe(false);
    expect(verifyValueRaw(PAYLOAD, old, rotated, sunset)).toBe(false);
    expect(verifyValueRaw(PAYLOAD, old, rotated, new Date(sunset.getTime() - 1000))).toBe(true);
  });

  it("rejects a v2 signature minted under the previous secret", () => {
    const forged = `v2.${legacySig(OLD_SECRET, PAYLOAD)}`;
    expect(verifyValueRaw(PAYLOAD, forged, rotated, BEFORE_SUNSET)).toBe(false);
  });

  it("rejects an untagged signature minted under the new secret once rotated", () => {
    // Untagged means legacy: after rotation it must match the previous
    // secret only, never silently widen to the current one.
    const untaggedNew = legacySig(NEW_SECRET, PAYLOAD);
    expect(verifyValueRaw(PAYLOAD, untaggedNew, rotated, BEFORE_SUNSET)).toBe(false);
  });

  it("never verifies against fallback secrets", () => {
    for (const name of ["APP_SESSION_SECRET", "BETTER_AUTH_SECRET", "DATABASE_URL"]) {
      const env = { [name]: OLD_SECRET };
      expect(verifyValueRaw(PAYLOAD, legacySig(OLD_SECRET, PAYLOAD), env, BEFORE_SUNSET)).toBe(
        false,
      );
      expect(
        verifyValueRaw(PAYLOAD, `v2.${legacySig(OLD_SECRET, PAYLOAD)}`, env, BEFORE_SUNSET),
      ).toBe(false);
    }
  });

  it("fails closed (false, never throws) when secrets are missing or short", () => {
    const sig = signValueRaw(PAYLOAD, { GO_LINK_SECRET: NEW_SECRET });
    expect(verifyValueRaw(PAYLOAD, sig, {}, BEFORE_SUNSET)).toBe(false);
    expect(verifyValueRaw(PAYLOAD, sig, { GO_LINK_SECRET: "short" }, BEFORE_SUNSET)).toBe(false);
    expect(verifyValueRaw(PAYLOAD, legacySig(OLD_SECRET, PAYLOAD), {}, BEFORE_SUNSET)).toBe(false);
  });

  it("rejects tampered payloads, unknown versions and malformed signatures", () => {
    const sig = signValueRaw(PAYLOAD, rotated);
    expect(verifyValueRaw(`${PAYLOAD}x`, sig, rotated, BEFORE_SUNSET)).toBe(false);
    expect(verifyValueRaw(PAYLOAD, sig.replace("v2.", "v3."), rotated, BEFORE_SUNSET)).toBe(false);
    expect(verifyValueRaw(PAYLOAD, "v2.short", rotated, BEFORE_SUNSET)).toBe(false);
    expect(verifyValueRaw(PAYLOAD, "", rotated, BEFORE_SUNSET)).toBe(false);
    expect(verifyValueRaw(PAYLOAD, undefined, rotated, BEFORE_SUNSET)).toBe(false);
    expect(
      verifyValueRaw(PAYLOAD, legacySig(OLD_SECRET, `${PAYLOAD}x`), rotated, BEFORE_SUNSET),
    ).toBe(false);
  });
});

describe("referral invite proof parsing", () => {
  it("parses a new v2 proof, including handles containing dots", () => {
    const sig = signValueRaw("invite:jona.dev", { GO_LINK_SECRET: NEW_SECRET });
    expect(parseInviteProof(formatInviteProof("jona.dev", sig))).toEqual({
      handle: "jona.dev",
      sig,
    });
    // A handle ending in .v2 stays unambiguous in the new format.
    expect(parseInviteProof(formatInviteProof("jona.v2", sig))).toEqual({
      handle: "jona.v2",
      sig,
    });
  });

  it("parses a legacy untagged proof", () => {
    const sig = legacySig(OLD_SECRET, "invite:jona");
    expect(parseInviteProof(`jona.${sig}`)).toEqual({ handle: "jona", sig });
  });

  it("rejects malformed proofs", () => {
    expect(parseInviteProof("")).toBeNull();
    expect(parseInviteProof("jona")).toBeNull();
    expect(parseInviteProof("jona.v2.short")).toBeNull();
    expect(parseInviteProof(".v2." + "a".repeat(32))).toBeNull();
  });
});
