import { createHmac, timingSafeEqual } from "node:crypto";
import { describe, expect, it } from "vitest";
import { currentSecret, secretCandidates, verifyWithAnySecret } from "./dual-secret";

const hmac = (secret: string, body: string) =>
  createHmac("sha256", secret).update(body).digest("hex");
const verify = (body: string, presented: string) => (secret: string) => {
  const expected = Buffer.from(hmac(secret, body), "hex");
  const got = Buffer.from(presented, "hex");
  return got.length === expected.length && timingSafeEqual(got, expected);
};

describe("dual-secret [CURRENT, PREVIOUS]", () => {
  it("candidates are current first, then previous, trimmed and deduped", () => {
    expect(secretCandidates("FOO", { FOO: " new ", FOO_PREVIOUS: "old" })).toEqual(["new", "old"]);
    expect(secretCandidates("FOO", { FOO: "same", FOO_PREVIOUS: "same" })).toEqual(["same"]);
    expect(secretCandidates("FOO", { FOO_PREVIOUS: "old" })).toEqual(["old"]);
    expect(secretCandidates("FOO", { FOO: "  ", FOO_PREVIOUS: "" })).toEqual([]);
    expect(secretCandidates("FOO", {})).toEqual([]);
  });

  it("signing secret is CURRENT only, never PREVIOUS", () => {
    expect(currentSecret("FOO", { FOO: "new", FOO_PREVIOUS: "old" })).toBe("new");
    expect(currentSecret("FOO", { FOO_PREVIOUS: "old" })).toBeNull();
  });

  it("artefacts signed under PREVIOUS still verify during overlap", () => {
    const env = { FOO: "new-secret", FOO_PREVIOUS: "old-secret" };
    expect(verifyWithAnySecret("FOO", verify("body", hmac("old-secret", "body")), env)).toBe(true);
    expect(verifyWithAnySecret("FOO", verify("body", hmac("new-secret", "body")), env)).toBe(true);
  });

  it("refuses unknown secrets and fails closed when unconfigured", () => {
    const env = { FOO: "new-secret", FOO_PREVIOUS: "old-secret" };
    expect(verifyWithAnySecret("FOO", verify("body", hmac("attacker", "body")), env)).toBe(false);
    expect(verifyWithAnySecret("FOO", verify("body", hmac("old-secret", "body")), {})).toBe(false);
    // After PREVIOUS is dropped, old artefacts stop verifying.
    expect(
      verifyWithAnySecret("FOO", verify("body", hmac("old-secret", "body")), { FOO: "new-secret" }),
    ).toBe(false);
  });
});
