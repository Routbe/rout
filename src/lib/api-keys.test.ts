import { describe, expect, it } from "vitest";
import {
  crc32Hex,
  hashApiKey,
  isPat,
  newApiKey,
  parseApiKey,
  patExpiresAt,
} from "./api-keys.server";

describe("rout_pat_ format (db/0322)", () => {
  it("mints rout_pat_<keyId>_<secret>_<crc32> with a public key-id", async () => {
    const pat = await newApiKey();
    expect(pat.key).toMatch(/^rout_pat_[0-9a-f]{16}_[0-9a-f]{64}_[0-9a-f]{8}$/);
    expect(pat.prefix).toBe(`rout_pat_${pat.keyId}`);
    // The prefix carries zero secret bits: the secret is not in it.
    const parsed = parseApiKey(pat.key);
    expect(parsed?.keyId).toBe(pat.keyId);
    expect(pat.prefix).not.toContain(parsed!.secret.slice(0, 8));
    expect(pat.secretHash).toBe(await hashApiKey(parsed!.secret));
    expect(isPat(pat.key)).toBe(true);
  });

  it("rejects a typo'd checksum, truncation and legacy rout_sk_ (hard cut)", async () => {
    const pat = await newApiKey();
    const flipped = pat.key.slice(0, -1) + (pat.key.endsWith("0") ? "1" : "0");
    expect(parseApiKey(flipped)).toBeNull();
    expect(parseApiKey(pat.key.slice(0, -4))).toBeNull();
    expect(parseApiKey(`rout_sk_${"a".repeat(48)}`)).toBeNull();
    expect(parseApiKey("")).toBeNull();
  });

  it("crc32 matches the IEEE check value", () => {
    expect(crc32Hex("123456789")).toBe("cbf43926");
  });

  it("expiry is mandatory, default-bounded and at most a year", () => {
    const now = new Date("2026-12-12T00:00:00Z");
    expect(patExpiresAt(90, now).toISOString()).toBe("2027-03-12T00:00:00.000Z");
    expect(patExpiresAt(365, now).getTime() - now.getTime()).toBe(365 * 86_400_000);
    for (const bad of [0, 7, 29, 91, 366, 3650]) {
      expect(() => patExpiresAt(bad, now), String(bad)).toThrow(/expiryDays/);
    }
  });
});
