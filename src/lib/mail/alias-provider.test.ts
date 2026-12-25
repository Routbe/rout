import { describe, expect, it } from "vitest";
import { selectAliasProvider } from "./alias-provider";

describe("alias provider selection is fail-closed", () => {
  it("unset or empty disables provisioning; there is no code default", () => {
    expect(selectAliasProvider(undefined)).toBe("disabled");
    expect(selectAliasProvider("")).toBe("disabled");
    expect(selectAliasProvider("   ")).toBe("disabled");
  });

  it("only the explicit own-engine value selects a provider", () => {
    expect(selectAliasProvider("stalwart")).toBe("stalwart");
    expect(selectAliasProvider(" Stalwart ")).toBe("stalwart");
  });

  it("the retired legacy provider and typos are invalid, never a guess", () => {
    // Allowlisted in scripts/check-no-improvmx.ts: this negative case is
    // what proves the retired value can never select a provider again.
    expect(selectAliasProvider("improvmx")).toBe("invalid");
    expect(selectAliasProvider("stalward")).toBe("invalid");
    expect(selectAliasProvider("disabled")).toBe("invalid");
  });
});
