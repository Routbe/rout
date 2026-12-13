import { afterEach, describe, expect, it } from "vitest";
import { errorRedirect, redirectWith } from "./authorize-redirect";
import { oidcIssuer } from "./native-endpoints";

const CB = "https://app.example.com/oauth/callback?dummy1=lorem&dummy2=ipsum";

afterEach(() => {
  delete process.env["NEXT_PUBLIC_APP_URL"];
});

describe("RFC 9207 iss on authorization responses", () => {
  it("success redirect carries code, state and iss", () => {
    const url = new URL(redirectWith(CB, "state-123", { code: "abc" }));
    expect(url.searchParams.get("code")).toBe("abc");
    expect(url.searchParams.get("state")).toBe("state-123");
    expect(url.searchParams.get("iss")).toBe(oidcIssuer());
    // Pre-existing query parameters of the registered URI survive.
    expect(url.searchParams.get("dummy1")).toBe("lorem");
  });

  it("error redirect carries error, state and iss", () => {
    const url = new URL(errorRedirect(CB, "state-123", "access_denied", "Geen toestemming."));
    expect(url.searchParams.get("error")).toBe("access_denied");
    expect(url.searchParams.get("state")).toBe("state-123");
    expect(url.searchParams.get("iss")).toBe(oidcIssuer());
  });

  it("error redirect without state still carries iss", () => {
    const url = new URL(errorRedirect(CB, null, "invalid_scope", "Onbekende scope."));
    expect(url.searchParams.has("state")).toBe(false);
    expect(url.searchParams.get("iss")).toBe(oidcIssuer());
  });

  it("a caller-supplied iss can never spoof the issuer", () => {
    const url = new URL(redirectWith(CB, "s", { code: "abc", iss: "https://evil.example.com" }));
    expect(url.searchParams.getAll("iss")).toEqual([oidcIssuer()]);
  });

  it("iss follows the configured issuer exactly", () => {
    process.env["NEXT_PUBLIC_APP_URL"] = "https://id.example.test/";
    const url = new URL(errorRedirect(CB, "s", "login_required", "Geen sessie."));
    expect(url.searchParams.get("iss")).toBe("https://id.example.test");
  });
});
