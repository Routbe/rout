import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// Negative-first guard: the magic-link / e-mail-code proof path must keep
// working when the crypto enclave is blocked. The only hash it needs is
// SHA256("rout:signin-guard:v1|<email>") — a public-salt throttle bucket
// over a user-typed address, recomputed identically by the server. It is
// not key material, so it must not depend on the enclave worker. Vault and
// ledger operations DO hold key material and stay fail-closed; that half
// is proven against the real client in crypto-enclave/client.test.ts.
//
// Boundaries stubbed here, and only here: the challenge server function
// and the proof-of-work Worker. Hashing and proof assembly run for real
// (real crypto.subtle). Any access to the enclave client throws, exactly
// as a blocked/crashed enclave worker surfaces to callers today.

const seen: { identityHash?: string; action?: string }[] = [];

vi.mock("@/lib/altcha.functions", () => ({
  getAltchaChallenge: async (input: { data: { identityHash?: string; action: string } }) => {
    seen.push(input.data);
    return {
      v: 2,
      algorithm: "ROUT-MH-SHA256",
      challenge: "a".repeat(64),
      salt: "salt?expires=9999999999",
      signature: "b".repeat(64),
      // Elevated tier: takeProof must solve this challenge itself instead
      // of spending a cached tier-0 proof, so the identityHash is used.
      tier: 2,
      expires: 9999999999,
      hard: true,
    };
  },
}));
vi.mock("@/lib/trusted-types", () => ({ trustedWorkerUrl: (u: URL) => u.href }));
vi.mock("@/lib/crypto-enclave/client", () => ({
  enclave: new Proxy(
    {},
    {
      get() {
        throw Object.assign(new Error("enclave:enclave_unavailable"), {
          code: "enclave_unavailable",
        });
      },
    },
  ),
}));

import { freshProof, takeProof, withAltcha } from "./altcha-client";

// SHA256("rout:signin-guard:v1|user@example.test"), computed independently
// of this codebase (sha256sum). Byte-identical to what the server derives
// in altcha.server.ts / signin-guard.server.ts.
const EXPECTED_IDENTITY_HASH = "ac1d2e52f31cd2e9c112ef77917a2a56a9e17240113e686f57d00b93ec54a5f1";

class PowWorkerStub {
  onmessage: ((event: { data: { nonce: string } }) => void) | null = null;
  onerror: (() => void) | null = null;
  onmessageerror: (() => void) | null = null;
  terminate() {}
  postMessage() {
    this.onmessage?.({ data: { nonce: "42" } });
  }
}

describe("altcha proof path with the crypto enclave blocked", () => {
  beforeEach(() => {
    seen.length = 0;
    vi.stubGlobal("Worker", PowWorkerStub);
    vi.stubGlobal("window", { location: { href: "https://rout.be/login" } });
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("takeProof succeeds and sends the exact server-side identity hash", async () => {
    const proof = await takeProof("  User@Example.Test ", "auth");
    expect(seen).toContainEqual({ identityHash: EXPECTED_IDENTITY_HASH, action: "auth" });
    expect(JSON.parse(atob(proof))).toMatchObject({ v: 2, nonce: "42" });
  });

  it("freshProof (the altcha_invalid retry) succeeds with the same hash", async () => {
    const proof = await freshProof("user@example.test", "auth");
    expect(seen).toContainEqual({ identityHash: EXPECTED_IDENTITY_HASH, action: "auth" });
    expect(JSON.parse(atob(proof))).toMatchObject({ v: 2, nonce: "42" });
  });

  it("withAltcha — the magic-link/e-mail-code wrapper — succeeds end to end", async () => {
    const result = await withAltcha("user@example.test", async (proof) => ({
      ok: true as const,
      proof,
    }));
    expect(result.ok).toBe(true);
    expect(JSON.parse(atob(result.proof))).toMatchObject({ v: 2, nonce: "42" });
  });

  it("altcha-client.ts does not import the crypto enclave at all", () => {
    const source = readFileSync("src/lib/altcha-client.ts", "utf8");
    expect(source).not.toContain("crypto-enclave");
  });

  it("fails closed, never silently skipping the identity hash, without crypto.subtle", async () => {
    vi.stubGlobal("crypto", {});
    await expect(takeProof("user@example.test", "auth")).rejects.toThrow(
      "altcha_identity_hash_unavailable",
    );
    // No challenge was requested without the throttle signal.
    expect(seen).toEqual([]);
  });
});
