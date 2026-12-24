import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  bookingSigningSecret,
  bookingTokenSecrets,
  checkBookingToken,
  signBookingToken,
  BOOKING_TOKEN_TTL_SECONDS,
} from "@/lib/booking-token";

const S = "x".repeat(40);
const AUTH = "a".repeat(40);
const NOW = 1_700_000_000;

/** Pre-v3 token exactly as the old code minted it: `exp.mac` over booking:v2. */
function legacyToken(secret: string, id: string, action: "accept" | "decline", exp: number): string {
  const mac = createHmac("sha256", secret).update(`booking:v2:${id}:${action}:${exp}`).digest("hex");
  return `${exp}.${mac}`;
}

describe("booking approval tokens (v3)", () => {
  it("signs v3 tokens and accepts a fresh one for the same booking and action", () => {
    const t = signBookingToken(S, "b1", "accept", NOW);
    expect(t).toMatch(/^v3\.\d+\.[0-9a-f]{64}$/);
    expect(checkBookingToken(S, "b1", "accept", t, NOW)).toBe(true);
  });
  it("rejects another action, booking or secret", () => {
    const t = signBookingToken(S, "b1", "accept", NOW);
    expect(checkBookingToken(S, "b1", "decline", t, NOW)).toBe(false);
    expect(checkBookingToken(S, "b2", "accept", t, NOW)).toBe(false);
    expect(checkBookingToken("y".repeat(40), "b1", "accept", t, NOW)).toBe(false);
  });
  it("rejects expired tokens and tokens expiring beyond one TTL", () => {
    const t = signBookingToken(S, "b1", "accept", NOW);
    expect(checkBookingToken(S, "b1", "accept", t, NOW + BOOKING_TOKEN_TTL_SECONDS + 1)).toBe(false);
    const farFuture = signBookingToken(S, "b1", "accept", NOW + BOOKING_TOKEN_TTL_SECONDS * 4);
    expect(checkBookingToken(S, "b1", "accept", farFuture, NOW)).toBe(false);
  });
  it("refuses to sign with a short secret", () => {
    expect(() => signBookingToken("short", "b1", "accept", NOW)).toThrow();
  });
});

describe("booking signing secret selection", () => {
  it("never falls back to BETTER_AUTH_SECRET for signing", () => {
    expect(() => bookingSigningSecret({})).toThrow();
    expect(() => bookingSigningSecret({ BETTER_AUTH_SECRET: AUTH })).toThrow();
    expect(bookingTokenSecrets({ BETTER_AUTH_SECRET: AUTH }).dedicated).toBeNull();
  });
  it("signs with the canonical dedicated secret, else the dedicated alias", () => {
    expect(bookingSigningSecret({ BOOKING_SIGNING_SECRET: S, BOOKING_TOKEN_SECRET: AUTH })).toBe(S);
    expect(bookingSigningSecret({ BOOKING_TOKEN_SECRET: AUTH })).toBe(AUTH);
    expect(bookingSigningSecret({ BOOKING_SIGNING_SECRET: "", BOOKING_TOKEN_SECRET: AUTH })).toBe(AUTH);
  });
  it("fails closed on a present-but-short canonical secret", () => {
    expect(() => bookingSigningSecret({ BOOKING_SIGNING_SECRET: "short", BOOKING_TOKEN_SECRET: AUTH })).toThrow();
    expect(bookingTokenSecrets({ BOOKING_SIGNING_SECRET: "short", BOOKING_TOKEN_SECRET: AUTH }).dedicated).toBeNull();
  });
  it("never verifies a v3 token with BETTER_AUTH_SECRET, even if it was minted with it", () => {
    const forged = signBookingToken(AUTH, "b1", "accept", NOW);
    const secrets = bookingTokenSecrets({ BOOKING_SIGNING_SECRET: S, BETTER_AUTH_SECRET: AUTH });
    expect(checkBookingToken(secrets, "b1", "accept", forged, NOW)).toBe(false);
    expect(checkBookingToken(bookingTokenSecrets({ BETTER_AUTH_SECRET: AUTH }), "b1", "accept", forged, NOW)).toBe(false);
  });
  it("verifies v3 tokens across a dedicated-secret rotation window", () => {
    const old = signBookingToken(AUTH, "b1", "accept", NOW);
    const secrets = bookingTokenSecrets({ BOOKING_SIGNING_SECRET: S, BOOKING_TOKEN_SECRET: AUTH });
    expect(checkBookingToken(secrets, "b1", "accept", old, NOW)).toBe(true);
    expect(checkBookingToken(secrets, "b1", "accept", signBookingToken(S, "b1", "accept", NOW), NOW)).toBe(true);
  });
});

describe("legacy booking tokens", () => {
  const exp = NOW + BOOKING_TOKEN_TTL_SECONDS;
  it("verifies a legacy token signed with BETTER_AUTH_SECRET until its expiry", () => {
    const secrets = bookingTokenSecrets({ BOOKING_SIGNING_SECRET: S, BETTER_AUTH_SECRET: AUTH });
    const t = legacyToken(AUTH, "b1", "accept", exp);
    expect(checkBookingToken(secrets, "b1", "accept", t, NOW)).toBe(true);
    expect(checkBookingToken(secrets, "b1", "accept", t, exp)).toBe(true);
    expect(checkBookingToken(secrets, "b1", "accept", t, exp + 1)).toBe(false);
  });
  it("verifies legacy tokens signed with either dedicated name", () => {
    const secrets = bookingTokenSecrets({ BOOKING_SIGNING_SECRET: S, BOOKING_TOKEN_SECRET: AUTH });
    expect(checkBookingToken(secrets, "b1", "decline", legacyToken(S, "b1", "decline", exp), NOW)).toBe(true);
    expect(checkBookingToken(secrets, "b1", "decline", legacyToken(AUTH, "b1", "decline", exp), NOW)).toBe(true);
  });
  it("rejects a far-future legacy token, so the legacy window cannot be extended", () => {
    const secrets = bookingTokenSecrets({ BETTER_AUTH_SECRET: AUTH });
    const t = legacyToken(AUTH, "b1", "accept", NOW + BOOKING_TOKEN_TTL_SECONDS * 52);
    expect(checkBookingToken(secrets, "b1", "accept", t, NOW)).toBe(false);
  });
  it("rejects legacy tokens for another booking or action, and malformed tokens", () => {
    const secrets = bookingTokenSecrets({ BETTER_AUTH_SECRET: AUTH });
    const t = legacyToken(AUTH, "b1", "accept", exp);
    expect(checkBookingToken(secrets, "b2", "accept", t, NOW)).toBe(false);
    expect(checkBookingToken(secrets, "b1", "decline", t, NOW)).toBe(false);
    for (const bad of ["", "v3.", "v2." + t, `${exp}.xyz`, `${exp}.${"0".repeat(64)}`]) {
      expect(checkBookingToken(secrets, "b1", "accept", bad, NOW)).toBe(false);
    }
  });
  it("ignores short candidates instead of verifying with them", () => {
    const secrets = bookingTokenSecrets({ BOOKING_SIGNING_SECRET: "short", BETTER_AUTH_SECRET: "tiny" });
    expect(secrets.legacy).toEqual([]);
    expect(checkBookingToken(secrets, "b1", "accept", legacyToken("tiny", "b1", "accept", exp), NOW)).toBe(false);
  });
});
