import { describe, expect, it } from "vitest";
import { edgeRedirectTarget, parseEdgeHost } from "./subdomain-edge";

describe("u/r edge host parsing", () => {
  it("accepts apex and single-label member hosts", () => {
    expect(parseEdgeHost("u.rout.be")).toEqual({ kind: "apex", namespace: "u" });
    expect(parseEdgeHost("alice.r.rout.be:443")).toEqual({ kind: "member", namespace: "r", label: "alice" });
  });
  it("rejects deeper, lookalike and trailing-dot hosts", () => {
    for (const h of ["a.b.u.rout.be", "alice.u.rout.be.", "-alice.u.rout.be", "alice_.u.rout.be"])
      expect(parseEdgeHost(h), h).toEqual({ kind: "invalid" });
    expect(parseEdgeHost("rout.be")).toBeNull();
    expect(parseEdgeHost("alice.rout.be")).toBeNull();
    expect(parseEdgeHost("alice.u.rout.be.evil.example")).toBeNull();
  });
  it("builds fixed-host 301 targets preserving profile subpaths", () => {
    expect(edgeRedirectTarget(parseEdgeHost("alice.u.rout.be")!, new URL("https://alice.u.rout.be/ask?x=1")))
      .toBe("https://rout.be/u/alice/ask?x=1");
    expect(edgeRedirectTarget(parseEdgeHost("alice.r.rout.be")!, new URL("https://alice.r.rout.be/")))
      .toBe("https://rout.be/@alice");
    expect(edgeRedirectTarget(parseEdgeHost("u.rout.be")!, new URL("https://u.rout.be/")))
      .toBe("https://rout.be/");
  });
});
