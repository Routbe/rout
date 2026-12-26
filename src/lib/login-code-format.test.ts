import { describe, expect, it } from "vitest";
import {
  crockfordSupportedByProbeOutcome,
  formatLoginCode,
  isCompleteLoginCode,
  LOGIN_CODE_ALPHABET,
  normalizeLoginCode,
  sanitizeLoginCodeInput,
} from "./login-code-format";

describe("8-character Crockford Base32 sign-in code", () => {
  it("alphabet is Crockford: 32 symbols, no I/L/O/U", () => {
    expect(LOGIN_CODE_ALPHABET).toHaveLength(32);
    expect(new Set(LOGIN_CODE_ALPHABET).size).toBe(32);
    for (const banned of ["I", "L", "O", "U"]) expect(LOGIN_CODE_ALPHABET).not.toContain(banned);
  });

  it("normalizes display form, lowercase, spaces and aliases", () => {
    expect(normalizeLoginCode("ABCD-EFGH")).toBe("ABCDEFGH");
    expect(normalizeLoginCode("abcd efgh")).toBe("ABCDEFGH");
    expect(normalizeLoginCode("abcdefgh")).toBe("ABCDEFGH");
    // Crockford aliases: O reads as 0, I and L read as 1.
    expect(normalizeLoginCode("OIL0-1234")).toBe("01101234");
  });

  it("refuses wrong lengths and non-alphabet characters", () => {
    expect(normalizeLoginCode("")).toBeNull();
    expect(normalizeLoginCode("ABC-DEF")).toBeNull();
    expect(normalizeLoginCode("ABCDEFGHJ")).toBeNull();
    expect(normalizeLoginCode("ABCD-EFGU")).toBeNull(); // U is not Crockford
    expect(normalizeLoginCode("ABCD-EFG!")).toBeNull();
  });

  it("still accepts a legacy 6-digit code during rollout", () => {
    expect(normalizeLoginCode("123456")).toBe("123456");
    expect(normalizeLoginCode("12345")).toBeNull();
    expect(normalizeLoginCode("1234567")).toBeNull();
  });

  it("formats as XXXX-XXXX for mail and plain text", () => {
    expect(formatLoginCode("ABCDEFGH")).toBe("ABCD-EFGH");
    expect(formatLoginCode("123456")).toBe("123456");
  });

  it("0338 probe: only the shape-accepted 'missing' outcome proves Crockford support", () => {
    // Pre-0338 the shape itself is refused; post-0338 the absent
    // probe code is reported missing. Everything else stays legacy.
    expect(crockfordSupportedByProbeOutcome("missing")).toBe(true);
    expect(crockfordSupportedByProbeOutcome("wrong")).toBe(false);
    expect(crockfordSupportedByProbeOutcome("ok")).toBe(false);
    expect(crockfordSupportedByProbeOutcome("locked")).toBe(false);
    expect(crockfordSupportedByProbeOutcome(undefined)).toBe(false);
    expect(crockfordSupportedByProbeOutcome(null)).toBe(false);
  });

  it("sanitizes form input and knows when it is complete", () => {
    expect(sanitizeLoginCodeInput("ab cd-efgh!")).toBe("ABCD-EFGH");
    expect(isCompleteLoginCode("ABCD-EFGH")).toBe(true);
    expect(isCompleteLoginCode("ABCD-EFG")).toBe(false);
  });
});
