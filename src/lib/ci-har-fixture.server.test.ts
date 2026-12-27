import { describe, expect, it } from "vitest";
import {
  CI_HAR_FIXTURE_USER_ID,
  CI_HAR_FIXTURE_VAULT_ID,
  CI_HAR_FIXTURE_WORKSPACE_NAME,
  fixtureUserForToken,
  fixtureVaultForSecret,
} from "./ci-har-fixture.server";
import {
  generateEphemeralSecret,
  openVaultPayload,
  vaultClaimProof,
} from "@/lib/vault/ephemeral-vault";

const token = "t".repeat(43);

describe("CI HAR fixture member", () => {
  it("recognises only the exact per-run token", () => {
    expect(fixtureUserForToken(token, token)?.id).toBe(CI_HAR_FIXTURE_USER_ID);
    expect(fixtureUserForToken("x".repeat(43), token)).toBeNull();
    expect(fixtureUserForToken(undefined, token)).toBeNull();
    expect(fixtureUserForToken(token, undefined)).toBeNull();
    // A short configured token is a misconfiguration, never a session.
    expect(fixtureUserForToken("short", "short")).toBeNull();
    // Near-miss tokens (another tenant guessing / replaying with a
    // mutated cookie) are not sessions either.
    expect(fixtureUserForToken(`${token} `, token)).toBeNull();
    expect(fixtureUserForToken(token.slice(1), token)).toBeNull();
    expect(fixtureUserForToken(token.toUpperCase(), token)).toBeNull();
    expect(fixtureUserForToken("", token)).toBeNull();
  });
});

describe("CI HAR fixture vault", () => {
  it("seals a payload the real claim secret opens, proof-gated", async () => {
    const secret = generateEphemeralSecret();
    const proof = await vaultClaimProof(secret);
    const res = await fixtureVaultForSecret(
      CI_HAR_FIXTURE_USER_ID,
      CI_HAR_FIXTURE_VAULT_ID,
      proof,
      secret,
    );
    expect(res?.status).toBe("ok");
    if (res?.status !== "ok") throw new Error("unreachable");
    const opened = await openVaultPayload<{ name: string }>(
      secret,
      CI_HAR_FIXTURE_VAULT_ID,
      res.encryptedPayload,
    );
    expect(opened.name).toBe(CI_HAR_FIXTURE_WORKSPACE_NAME);
    expect(Date.parse(res.expiresAt)).toBeGreaterThan(Date.now());
  });

  it("refuses a wrong proof, a wrong member and a missing secret", async () => {
    const secret = generateEphemeralSecret();
    const proof = await vaultClaimProof(secret);
    await expect(
      fixtureVaultForSecret(CI_HAR_FIXTURE_USER_ID, CI_HAR_FIXTURE_VAULT_ID, "x".repeat(43), secret),
    ).resolves.toEqual({ status: "invalid" });
    await expect(
      fixtureVaultForSecret(
        "00000000-0000-4000-8000-000000000001",
        CI_HAR_FIXTURE_VAULT_ID,
        proof,
        secret,
      ),
    ).resolves.toEqual({ status: "invalid" });
    await expect(
      fixtureVaultForSecret(CI_HAR_FIXTURE_USER_ID, CI_HAR_FIXTURE_VAULT_ID, proof, undefined),
    ).resolves.toEqual({ status: "invalid" });
  });

  it("refuses a proof derived from another vault's secret (cross-tenant replay)", async () => {
    const secret = generateEphemeralSecret();
    const otherSecret = generateEphemeralSecret();
    await expect(
      fixtureVaultForSecret(
        CI_HAR_FIXTURE_USER_ID,
        CI_HAR_FIXTURE_VAULT_ID,
        await vaultClaimProof(otherSecret),
        secret,
      ),
    ).resolves.toEqual({ status: "invalid" });
    // Empty / malformed proofs never open, even for the fixture member.
    for (const proof of ["", "x", "A".repeat(44)]) {
      await expect(
        fixtureVaultForSecret(CI_HAR_FIXTURE_USER_ID, CI_HAR_FIXTURE_VAULT_ID, proof, secret),
      ).resolves.toEqual({ status: "invalid" });
    }
  });

  it("leaves every other vault to the real database path", async () => {
    const secret = generateEphemeralSecret();
    await expect(
      fixtureVaultForSecret(
        CI_HAR_FIXTURE_USER_ID,
        "00000000-0000-4000-8000-000000000002",
        await vaultClaimProof(secret),
        secret,
      ),
    ).resolves.toBeNull();
  });
});
