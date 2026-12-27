import { describe, expect, it } from "vitest";
import {
  assertCiHarFixtureBuildAllowed,
  ciHarFixtureBuild,
  isCiHarFixtureSpecifier,
} from "./ci-har-fixture-fence";

describe("CI HAR fixture compile-time fence", () => {
  it("is off unless the build explicitly opts in", () => {
    expect(ciHarFixtureBuild({})).toBe(false);
    expect(ciHarFixtureBuild({ ROUT_CI_HAR_FIXTURE: "0" })).toBe(false);
    expect(ciHarFixtureBuild({ ROUT_CI_HAR_FIXTURE: "true" })).toBe(false);
    expect(ciHarFixtureBuild({ ROUT_CI_HAR_FIXTURE: "1" })).toBe(true);
  });

  it("refuses a fixture build outside CI", () => {
    expect(() => assertCiHarFixtureBuildAllowed({ ROUT_CI_HAR_FIXTURE: "1" })).toThrow(
      /only allowed in CI/,
    );
    expect(() =>
      assertCiHarFixtureBuildAllowed({ ROUT_CI_HAR_FIXTURE: "1", CI: "true" }),
    ).not.toThrow();
    expect(() => assertCiHarFixtureBuildAllowed({})).not.toThrow();
  });

  it("matches the fixture specifier in every import shape the app uses", () => {
    expect(isCiHarFixtureSpecifier("@/lib/ci-har-fixture.server")).toBe(true);
    expect(isCiHarFixtureSpecifier("/src/lib/ci-har-fixture.server.ts")).toBe(true);
    expect(isCiHarFixtureSpecifier("./ci-har-fixture.server")).toBe(false);
    expect(isCiHarFixtureSpecifier("@/lib/ci-har-fixture-fence")).toBe(false);
    expect(isCiHarFixtureSpecifier("@/lib/auth/session.server")).toBe(false);
  });
});
