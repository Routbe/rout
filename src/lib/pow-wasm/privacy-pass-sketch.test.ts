import { describe, expect, it } from "vitest";
import {
  PRIVACY_PASS_ENABLED,
  parsePrivateTokenHeader,
  validateChallengeV3,
} from "./privacy-pass-sketch";

const NOW = 1_800_000_000;
const GOOD = {
  v: 3,
  algorithm: "PRIVACY-PASS",
  tokenType: 0x0001,
  host: "rout.be",
  action: "auth",
  tier: 1,
  expires: NOW + 300,
  challenge: "dGVzdC1jaGFsbGVuZ2UtYnl0ZXM",
};

describe("Privacy Pass v3 sketch (RFC 9576-9578, zero-IP)", () => {
  it("is hard-off by default: no envelope or header is accepted", () => {
    expect(PRIVACY_PASS_ENABLED).toBe(false);
    expect(validateChallengeV3(GOOD, NOW)).toEqual({
      ok: false,
      reason: "privacy_pass_disabled",
    });
    expect(
      parsePrivateTokenHeader(
        'PrivateToken token="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", challenge="dGVzdA"',
      ),
    ).toBeNull();
  });

  it("accepts a well-formed zero-IP envelope when sketched enabled", () => {
    const verdict = validateChallengeV3(GOOD, NOW, true);
    expect(verdict.ok).toBe(true);
    if (verdict.ok) {
      expect(verdict.challenge.host).toBe("rout.be");
      expect(verdict.challenge.tier).toBe(1);
    }
    expect(validateChallengeV3({ ...GOOD, tokenType: 0x0002 }, NOW, true).ok).toBe(true);
  });

  it("refuses any address-derived binding field (zero-IP)", () => {
    for (const field of ["ip", "bucketHash", "bkt", "egress", "clientIp"]) {
      expect(validateChallengeV3({ ...GOOD, [field]: "x" }, NOW, true)).toEqual({
        ok: false,
        reason: `zero_ip_violation:${field}`,
      });
    }
  });

  it("refuses unknown token types, bad hosts and stale challenges", () => {
    expect(validateChallengeV3({ ...GOOD, tokenType: 0x0003 }, NOW, true).ok).toBe(false);
    expect(validateChallengeV3({ ...GOOD, host: "ROUT.BE.evil" }, NOW, true).ok).toBe(false);
    expect(validateChallengeV3({ ...GOOD, expires: NOW - 1 }, NOW, true).ok).toBe(false);
    expect(validateChallengeV3({ ...GOOD, expires: NOW + 301 }, NOW, true).ok).toBe(false);
    expect(validateChallengeV3({ ...GOOD, tier: 3 }, NOW, true).ok).toBe(false);
    expect(validateChallengeV3(null, NOW, true).ok).toBe(false);
  });

  it("parses only the exact RFC 9577 PrivateToken shape", () => {
    expect(
      parsePrivateTokenHeader(
        'PrivateToken token="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", challenge="dGVzdA"',
        true,
      ),
    ).toEqual({
      token: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      challenge: "dGVzdA",
    });
    for (const bad of [
      'PrivateToken token="short", challenge="dGVzdA"',
      'Bearer token="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"',
      'PrivateToken challenge="dGVzdA", token="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"',
      'PrivateToken token="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"',
      null,
    ]) {
      expect(parsePrivateTokenHeader(bad, true)).toBeNull();
    }
  });
});
