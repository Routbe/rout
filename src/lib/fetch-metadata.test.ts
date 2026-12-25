import { describe, expect, it } from "vitest";
import { fetchMetadataDecision, isFetchMetadataExempt } from "./fetch-metadata";

function post(path: string, headers: Record<string, string> = {}): Request {
  return new Request(`https://rout.be${path}`, { method: "POST", headers });
}

describe("fetch-metadata gate", () => {
  it("refuses cross-site and same-site mutating browser requests", () => {
    expect(fetchMetadataDecision(post("/api/auth/sign-in/magic-link", { "sec-fetch-site": "cross-site" })).allowed).toBe(false);
    expect(fetchMetadataDecision(post("/api/auth/sign-in/magic-link", { "sec-fetch-site": "same-site" })).allowed).toBe(false);
    expect(fetchMetadataDecision(post("/api/auth/sign-in/magic-link", { origin: "https://evil.example" })).allowed).toBe(false);
  });

  it("allows same-origin and headerless non-browser requests", () => {
    expect(fetchMetadataDecision(post("/api/auth/sign-in/magic-link", { "sec-fetch-site": "same-origin" })).allowed).toBe(true);
    expect(fetchMetadataDecision(post("/api/auth/sign-in/magic-link")).allowed).toBe(true);
  });

  it("exempts exactly the magic-link redemption POST, nothing around it", () => {
    // Token-authenticated, gateway enforces same-origin itself; the generic
    // gate must not veto the confirm form's navigation headers.
    expect(isFetchMetadataExempt("/api/auth/magic-link/verify")).toBe(true);
    expect(
      fetchMetadataDecision(post("/api/auth/magic-link/verify", { origin: "null", "sec-fetch-site": "same-origin" })).allowed,
    ).toBe(true);
    expect(isFetchMetadataExempt("/api/auth/magic-link")).toBe(false);
    expect(isFetchMetadataExempt("/api/auth/sign-in/magic-link")).toBe(false);
    expect(isFetchMetadataExempt("/api/auth/get-session")).toBe(false);
  });
});
