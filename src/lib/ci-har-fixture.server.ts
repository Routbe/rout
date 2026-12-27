/**
 * Ephemeral seeded fixture for the authenticated vault HAR leg
 * (scripts/har-leak-check.mjs, docs/security/HAR-LEAK-CHECK.md).
 *
 * COMPILE-TIME FENCED: vite.config.ts resolves this specifier to an
 * inert stub in every build that was not explicitly started as a CI
 * fixture build (ROUT_CI_HAR_FIXTURE=1 with CI=true), so none of this
 * code — and none of its marker strings — exists in a production
 * bundle. The HAR workflow greps the real dist output both ways.
 *
 * What it seeds, per CI run, with zero production credentials:
 *  - one fixture member session, recognised only by a per-run random
 *    token (HAR_FIXTURE_SESSION_TOKEN) presented as a cookie; and
 *  - one ephemeral vault sealed under a per-run random secret
 *    (HAR_FIXTURE_VAULT_SECRET) with the real sealVaultPayload, so
 *    the browser enclave derives the real claim proof, this module
 *    verifies it exactly like readVerifiedVault does, and the
 *    enclave really decrypts the returned ciphertext.
 *
 * What it deliberately does not prove: Better Auth session lookup,
 * the public.users bridge, RLS or the rout_ephemeral_vault_* SQL
 * functions. Those stay covered by their own gates; this fixture
 * exists so the fragment secret's path through an authenticated
 * claim page (wire, Referer, console, storage, final URL) is
 * HAR-proven instead of reported NOT RUN.
 */
import { timingSafeEqual } from "node:crypto";
import type { SessionUser } from "@/lib/auth/session.server";
import { isEphemeralSecret, sealVaultPayload, vaultClaimProof } from "@/lib/vault/ephemeral-vault";

/** Grepped for in dist by the HAR workflow; must never appear in a normal build. */
export const CI_HAR_FIXTURE_MARKER = "ROUT_CI_HAR_FIXTURE_V1";
export const CI_HAR_FIXTURE_COOKIE = "rout_ci_har_fixture";
export const CI_HAR_FIXTURE_USER_ID = "00000000-0000-4000-8000-00000000c1a2";
export const CI_HAR_FIXTURE_VAULT_ID = "00000000-0000-4000-8000-00000000c1a1";
export const CI_HAR_FIXTURE_WORKSPACE_NAME = "CI HAR fixture workspace";

function equal(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

/** The fixture member, only for the exact per-run token. Pure for tests. */
export function fixtureUserForToken(
  cookieValue: string | undefined,
  expectedToken: string | undefined,
): SessionUser | null {
  if (!expectedToken || expectedToken.length < 32 || !cookieValue) return null;
  if (!equal(cookieValue, expectedToken)) return null;
  return {
    id: CI_HAR_FIXTURE_USER_ID,
    email: "ci-har-fixture@rout.invalid",
    emailConfirmedAt: "2026-01-01T00:00:00.000Z",
    // signup_profile_applied: the post-sign-in chores must not fire
    // database writes for a member that has no database row.
    userMetadata: { signup_profile_applied: true, ci_har_fixture: CI_HAR_FIXTURE_MARKER },
    appMetadata: {},
    createdAt: "2026-01-01T00:00:00.000Z",
    lastSignInAt: null,
  };
}

/** Session hook for currentUser(); inert stub outside fixture builds. */
export async function ciHarFixtureUser(): Promise<SessionUser | null> {
  const expected = process.env["HAR_FIXTURE_SESSION_TOKEN"];
  if (!expected) return null;
  const { readRequestCookie } = await import("@/lib/request-context");
  return fixtureUserForToken(readRequestCookie(CI_HAR_FIXTURE_COOKIE), expected);
}

export type FixtureVaultResult =
  | { status: "ok"; encryptedPayload: string; expiresAt: string }
  | { status: "invalid" };

/**
 * The seeded vault, only for the fixture member and only against a
 * valid claim proof for the per-run secret. Returns null for every
 * other vault id so the real database path stays authoritative.
 * Pure apart from the real vault crypto, for tests.
 */
export async function fixtureVaultForSecret(
  userId: string,
  vaultId: string,
  claimProof: string,
  secret: string | undefined,
): Promise<FixtureVaultResult | null> {
  if (vaultId.toLowerCase() !== CI_HAR_FIXTURE_VAULT_ID) return null;
  if (userId !== CI_HAR_FIXTURE_USER_ID || !isEphemeralSecret(secret)) {
    return { status: "invalid" };
  }
  if (!equal(claimProof, await vaultClaimProof(secret))) return { status: "invalid" };
  const encryptedPayload = await sealVaultPayload(secret, CI_HAR_FIXTURE_VAULT_ID, {
    name: CI_HAR_FIXTURE_WORKSPACE_NAME,
    slug: "ci-har-fixture",
    description: CI_HAR_FIXTURE_MARKER,
  });
  return {
    status: "ok",
    encryptedPayload,
    expiresAt: new Date(Date.now() + 60 * 60_000).toISOString(),
  };
}

/** Vault hook for openEphemeralVault(); inert stub outside fixture builds. */
export async function ciHarFixtureVault(
  userId: string,
  vaultId: string,
  claimProof: string,
): Promise<FixtureVaultResult | null> {
  return fixtureVaultForSecret(userId, vaultId, claimProof, process.env["HAR_FIXTURE_VAULT_SECRET"]);
}
