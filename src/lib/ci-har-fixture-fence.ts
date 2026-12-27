/**
 * Compile-time fence for the CI HAR fixture (see
 * src/lib/ci-har-fixture.server.ts and docs/security/HAR-LEAK-CHECK.md).
 *
 * The fixture implementation is a real authenticated-session +
 * seeded-vault stand-in, so it must be physically absent from every
 * non-CI bundle, not merely switched off at runtime: an env-gated
 * backdoor in the production artifact would be one leaked env var
 * away from a live session. vite.config.ts therefore resolves the
 * fixture specifier to an inert stub unless the build itself was
 * started as a CI fixture build, exactly like the admin-shell
 * exclusion. The HAR workflow proves both directions on the real
 * dist output: the fixture marker is absent from a normal build and
 * present in the fixture build.
 *
 * This module is imported by vite.config.ts and its test only. App
 * code must never import it: the marker and the fixture logic live in
 * the fenced server module, and keeping this contract out of the app
 * graph is what makes the bundle grep a meaningful fence proof.
 */

/** True only for a build explicitly started as the CI fixture build. */
export function ciHarFixtureBuild(env: Record<string, string | undefined>): boolean {
  return env["ROUT_CI_HAR_FIXTURE"] === "1";
}

/**
 * A fixture build outside CI is refused, never silently produced:
 * the only legitimate producer of this artifact is the HAR workflow,
 * and a developer or release build that somehow inherited the flag
 * must fail loudly instead of shipping a session fixture.
 */
export function assertCiHarFixtureBuildAllowed(env: Record<string, string | undefined>): void {
  if (ciHarFixtureBuild(env) && env["CI"] !== "true") {
    throw new Error(
      "ROUT_CI_HAR_FIXTURE=1 is only allowed in CI (CI=true); refusing to build the HAR fixture artifact",
    );
  }
}

/** Matches every specifier that names the fenced fixture module. */
export function isCiHarFixtureSpecifier(id: string): boolean {
  return /(?:^|\/)lib\/ci-har-fixture\.server(?:\.ts)?$/.test(id);
}
