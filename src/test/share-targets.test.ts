import { describe, expect, it } from "vitest";
import { SHARE_TARGETS, shareTargetUrl } from "@/components/dashboard/ShareCardWidgets";

describe("Command Center share widget", () => {
  it("shares the main page at the username", () => expect(shareTargetUrl("https://rout.be", "marijke", "hub")).toBe("https://rout.be/marijke"));
  it("shares the anonymous question page", () => expect(shareTargetUrl("https://rout.be/", "marijke", "ask")).toBe("https://rout.be/marijke/ask"));
  it("offers tip but no donation or live page", () => {
    const ids = SHARE_TARGETS.map((x) => x.id) as string[];
    expect(ids).toContain("tip");
    expect(ids).not.toContain("donate");
    expect(ids).not.toContain("live");
  });
  it("shares the chosen appointment type", () => {
    expect(shareTargetUrl("https://rout.be", "marijke", "booking", "0b6c2a8e-1f1e-4c1a-9a8e-1d2c3b4a5f60")).toBe("https://rout.be/marijke/booking?event=0b6c2a8e-1f1e-4c1a-9a8e-1d2c3b4a5f60");
    expect(shareTargetUrl("https://rout.be", "marijke", "tip", "x")).toBe("https://rout.be/marijke/tip");
  });
});
