import { describe, expect, it } from "vitest";
import {
  codeBindingDecision,
  isValidDpopJkt,
  openRefreshSuccessor,
  responseTypeDecision,
  sealRefreshSuccessor,
  REFRESH_GRACE_SECONDS,
} from "./code-binding";

const JKT = "a".repeat(43);
const OTHER_JKT = "b".repeat(43);
const SECRET = "test-secret-that-is-at-least-32-chars-long";

describe("G6 dpop_jkt shape (RFC 7638 SHA-256 thumbprint)", () => {
  it("accepts exactly 43 base64url chars", () => {
    expect(isValidDpopJkt(JKT)).toBe(true);
    expect(isValidDpopJkt("Ab3-_".repeat(8) + "Ab3")).toBe(true);
  });
  it("rejects padding, wrong lengths, non-strings and foreign alphabets", () => {
    for (const bad of [
      "",
      "a".repeat(42),
      "a".repeat(44),
      `${"a".repeat(42)}=`,
      `${"a".repeat(42)}+`,
      `${"a".repeat(42)}/`,
      ` ${"a".repeat(42)}`,
      null,
      undefined,
      42,
      {},
    ]) {
      expect(isValidDpopJkt(bad), String(bad)).toBe(false);
    }
  });
});

describe("G6 code binding at /token", () => {
  it("unbound code keeps today's behaviour (proof optional)", () => {
    expect(codeBindingDecision({ boundJkt: null, presentedJkt: null }).ok).toBe(true);
    expect(codeBindingDecision({ boundJkt: undefined, presentedJkt: JKT }).ok).toBe(true);
  });
  it("bound code redeems only with a proof from the bound key", () => {
    expect(codeBindingDecision({ boundJkt: JKT, presentedJkt: JKT }).ok).toBe(true);
    const missing = codeBindingDecision({ boundJkt: JKT, presentedJkt: null });
    expect(missing.ok).toBe(false);
    if (!missing.ok) expect(missing.error).toBe("invalid_dpop_proof");
    const wrong = codeBindingDecision({ boundJkt: JKT, presentedJkt: OTHER_JKT });
    expect(wrong.ok).toBe(false);
    if (!wrong.ok) expect(wrong.error).toBe("invalid_dpop_proof");
    // No case/whitespace tolerance on the thumbprint comparison.
    expect(codeBindingDecision({ boundJkt: JKT, presentedJkt: JKT.toUpperCase() }).ok).toBe(false);
    expect(codeBindingDecision({ boundJkt: JKT, presentedJkt: ` ${JKT}` }).ok).toBe(false);
  });
  it("a malformed stored binding fails closed, never as unbound", () => {
    const d = codeBindingDecision({ boundJkt: "not-a-thumbprint", presentedJkt: JKT });
    expect(d.ok).toBe(false);
    if (!d.ok) expect(d.error).toBe("invalid_grant");
  });
});

describe("G7 response_type server-side", () => {
  it("accepts exactly code", () => {
    expect(responseTypeDecision("code").ok).toBe(true);
  });
  it("rejects missing, implicit, hybrid, none and case variants", () => {
    for (const bad of [
      null,
      undefined,
      "",
      "token",
      "id_token",
      "code token",
      "code id_token",
      "code id_token token",
      "none",
      "CODE",
      " code",
      "code ",
      42,
    ]) {
      const d = responseTypeDecision(bad);
      expect(d.ok, String(bad)).toBe(false);
      if (!d.ok) expect(d.error).toBe("unsupported_response_type");
    }
  });
});

describe("G8 sealed refresh successor", () => {
  const binding = { clientId: "client-1", predecessorHash: "c".repeat(43) };
  it("round-trips only for the same client + predecessor", async () => {
    const sealed = await sealRefreshSuccessor("successor-token-value-123456", binding, SECRET);
    expect(sealed).not.toContain("successor");
    await expect(openRefreshSuccessor(sealed, binding, SECRET)).resolves.toBe(
      "successor-token-value-123456",
    );
    await expect(
      openRefreshSuccessor(sealed, { ...binding, clientId: "client-2" }, SECRET),
    ).resolves.toBeNull();
    await expect(
      openRefreshSuccessor(sealed, { ...binding, predecessorHash: "d".repeat(43) }, SECRET),
    ).resolves.toBeNull();
    await expect(openRefreshSuccessor(sealed, binding, `${SECRET}x`)).resolves.toBeNull();
  });
  it("tampered or malformed ciphertext opens to null, never throws", async () => {
    const sealed = await sealRefreshSuccessor("successor-token-value-123456", binding, SECRET);
    const [iv, ct] = sealed.split(".");
    // Flip the FIRST ciphertext character: every bit of it is significant.
    // (Flipping near the end can touch only base64url padding bits and
    // decode to the identical bytes, making this test flaky.)
    const flipped = `${iv}.${ct!.startsWith("A") ? "B" : "A"}${ct!.slice(1)}`;
    await expect(openRefreshSuccessor(flipped, binding, SECRET)).resolves.toBeNull();
    for (const bad of ["", "no-dot", "a.b.c", ".", "x".repeat(2000)]) {
      await expect(openRefreshSuccessor(bad, binding, SECRET)).resolves.toBeNull();
    }
  });
  it("grace window is narrow and positive", () => {
    expect(REFRESH_GRACE_SECONDS).toBeGreaterThan(0);
    expect(REFRESH_GRACE_SECONDS).toBeLessThanOrEqual(60);
  });
});
