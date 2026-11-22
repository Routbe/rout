import { describe, expect, it } from "vitest";
import { aliasCheckInputIssue, ALIAS_CHECK_RULE } from "@/lib/alias-check";

describe("the /u/ availability probe refuses look-alike input", () => {
  it.each(["jona2026", "@jona2026", "Jona2026"])("accepts canonical %s", (h) => {
    expect(aliasCheckInputIssue(h)).toBeNull();
  });
  it.each([
    "јona2026", // Cyrillic j
    "ｊｏｎａ2026", // full-width
    "jona2026\u0000",
    "jona%2500026",
    "jo na2026",
    "../jona2026",
    "jöna2026",
  ])("refuses %s", (h) => {
    expect(aliasCheckInputIssue(h)).toBe("invalid");
  });
  it("limits probes to 30 per member per minute", () => {
    expect(ALIAS_CHECK_RULE).toEqual({ limit: 30, windowSec: 60 });
  });
});
