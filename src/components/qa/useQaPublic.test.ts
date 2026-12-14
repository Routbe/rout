import { describe, expect, it, vi } from "vitest";

vi.mock("@/lib/questions.functions", () => ({ getQaPublic: vi.fn() }));

import { qaPaths } from "./useQaPublic";

describe("qaPaths", () => {
  it("builds root and alias paths for a valid handle", () => {
    expect(qaPaths("jona", "root")).toEqual({ profile: "/jona", ask: "/jona/ask" });
    expect(qaPaths("jona", "alias")).toEqual({ profile: "/u/jona", ask: "/u/jona/ask" });
    expect(qaPaths("a.b-c_d9", "root").ask).toBe("/a.b-c_d9/ask");
    expect(qaPaths("@jona", "root").ask).toBe("/jona/ask");
  });

  it("never lets a crafted handle become a protocol-relative or cross-origin URL", () => {
    for (const evil of ["//evil.example", "https://evil.example", "/\\evil.example", "..", "../ask", ".hidden", "a/b", "a?b", "a#b", "a b", "", "@@jona"]) {
      const { profile, ask } = qaPaths(evil, "root");
      expect(profile).toBe("/-");
      expect(ask).toBe("/-/ask");
      expect(qaPaths(evil, "alias").ask).toBe("/u/-/ask");
    }
  });
});
