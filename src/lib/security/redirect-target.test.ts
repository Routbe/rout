import { describe, expect, it } from "vitest";
import { publicShortLinkDestination } from "./redirect-target";

describe("public short-link destination", () => {
  it("shows the leaving confirmation even for a verified owner's external target", () => {
    expect(publicShortLinkDestination("https://phishing.example/login")).toBe(
      `/leaving?target=${encodeURIComponent("https://phishing.example/login")}`,
    );
  });

  it("keeps first-party paths direct and rejects unsafe targets", () => {
    expect(publicShortLinkDestination("/studio")).toBe("/studio");
    expect(publicShortLinkDestination("https://rout.be/studio")).toBe("https://rout.be/studio");
    expect(publicShortLinkDestination("javascript:alert(1)")).toBeNull();
  });
});
