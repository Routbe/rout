import { describe, expect, it } from "vitest";
import { TOKEN_TTL_DEFAULT, clampTokenTtl, idTokenTtl } from "./token-ttl";

describe("token TTL policy (M6)", () => {
  it("defaults to 15 minutes", () => {
    expect(TOKEN_TTL_DEFAULT).toBe(900);
    expect(clampTokenTtl(null)).toBe(900);
    expect(clampTokenTtl(undefined)).toBe(900);
    expect(clampTokenTtl(0)).toBe(900);
  });
  it("clamps explicit client choices to 5 min - 24 h", () => {
    expect(clampTokenTtl(60)).toBe(300);
    expect(clampTokenTtl(3600)).toBe(3600);
    expect(clampTokenTtl(999_999)).toBe(86_400);
  });
  it("keeps ID tokens at most 15 minutes", () => {
    expect(idTokenTtl(300)).toBe(300);
    expect(idTokenTtl(900)).toBe(900);
    expect(idTokenTtl(86_400)).toBe(900);
  });
});
