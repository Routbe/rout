import { describe, expect, it } from "vitest";
import { improvmxExplicitlyEnabled, resolveAliasProvider } from "./alias-provider";

describe("alias provider selection is fail-closed (no ImprovMX default)", () => {
  it("unset, empty and whitespace mean disabled, never improvmx", () => {
    expect(resolveAliasProvider({})).toBe("disabled");
    expect(resolveAliasProvider({ MAIL_ALIAS_PROVIDER: "" })).toBe("disabled");
    expect(resolveAliasProvider({ MAIL_ALIAS_PROVIDER: "  " })).toBe("disabled");
  });

  it("a present IMPROVMX_API_KEY selects nothing on its own", () => {
    const env = { IMPROVMX_API_KEY: "test-key" };
    expect(resolveAliasProvider(env)).toBe("disabled");
    expect(improvmxExplicitlyEnabled(env)).toBe(false);
  });

  it("improvmx is reachable only by explicit opt-in (case/space tolerant)", () => {
    expect(resolveAliasProvider({ MAIL_ALIAS_PROVIDER: "improvmx" })).toBe("improvmx");
    expect(resolveAliasProvider({ MAIL_ALIAS_PROVIDER: " ImprovMX " })).toBe("improvmx");
    expect(improvmxExplicitlyEnabled({ MAIL_ALIAS_PROVIDER: "improvmx" })).toBe(true);
  });

  it("stalwart stays stalwart and unknown values are invalid, not a guess", () => {
    expect(resolveAliasProvider({ MAIL_ALIAS_PROVIDER: "stalwart" })).toBe("stalwart");
    expect(resolveAliasProvider({ MAIL_ALIAS_PROVIDER: "cloudflare" })).toBe("invalid");
    expect(resolveAliasProvider({ MAIL_ALIAS_PROVIDER: "improvmx2" })).toBe("invalid");
    expect(improvmxExplicitlyEnabled({ MAIL_ALIAS_PROVIDER: "stalwart" })).toBe(false);
    expect(improvmxExplicitlyEnabled({ MAIL_ALIAS_PROVIDER: "cloudflare" })).toBe(false);
  });
});
