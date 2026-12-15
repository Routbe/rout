import { describe, expect, it } from "vitest";
import { parseMaxAge, parseOidcPrompt, validAccessClaims } from "./token-policy";
import { fapiAuthorizeDecision, fapiTokenDecision } from "./fapi-profile";
import { deriveGuestSecrets, guestScope } from "@/lib/crypto-enclave/guest-vault";
import { GUEST_PRF_SALT } from "@/lib/crypto-enclave/guest-vault-constants";
import { keyId } from "@/lib/crypto-enclave/pqc-envelope";
import { hashToken } from "@/lib/auth/token-hash.server";
import { accessTokenHash, jwkThumbprint, normalizeHtu } from "@/lib/protocol/dpop";
import { buildReducedHashTree, reducedHashTreeRoot } from "@/lib/evidence/ers";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  hashSessionToken,
  isStoredSessionToken,
  storedSessionToken,
} from "@/lib/auth/session-token-hash";
/**
 * Shared vectors with crates/rout-crypto-core (Rust mirror of the pure
 * policy in token-policy.ts / fapi-profile.ts). The same inputs and
 * outcomes are asserted in the crate's unit tests and differential
 * fuzz targets; if a vector changes here, change it there too — the
 * Rust core must never silently diverge from the live policy. The
 * core is wired into the request path (WASM engine, see
 * docs/security/CRYPTO-CORE-CONSOLIDATION.md), so these vectors pin
 * runtime behaviour on both sides of the boundary.
 */
describe("rout-crypto-core shared policy vectors", () => {
  const claims = {
    iss: "https://rout.be",
    token_use: "access",
    sub: "pairwise-1",
    aud: ["app"],
    scope: "openid",
    exp: 2_000,
    iat: 1_000,
  };

  it("token policy vectors match the Rust mirror", () => {
    expect(validAccessClaims(claims, "https://rout.be", 1_500)).toBe(true);
    expect(validAccessClaims({ ...claims, exp: 1_500 }, "https://rout.be", 1_500)).toBe(false);
    expect(validAccessClaims({ ...claims, iat: 1_501 }, "https://rout.be", 1_500)).toBe(false);
    expect(validAccessClaims({ ...claims, aud: [""] }, "https://rout.be", 1_500)).toBe(false);
    expect(validAccessClaims(claims, "https://evil.example", 1_500)).toBe(false);
  });

  it("prompt and max_age vectors match the Rust mirror", () => {
    expect(parseOidcPrompt(null)).toEqual([]);
    expect(parseOidcPrompt("none")).toEqual(["none"]);
    expect(() => parseOidcPrompt("none login")).toThrow();
    expect(() => parseOidcPrompt("login login")).toThrow();
    expect(() => parseOidcPrompt("bogus")).toThrow();
    expect(parseMaxAge(null)).toBeNull();
    expect(parseMaxAge("300")).toBe(300);
    expect(() => parseMaxAge("-1")).toThrow();
    expect(() => parseMaxAge("9007199254740992")).toThrow();
  });

  it("FAPI downgrade vectors match the Rust mirror", () => {
    const client = {
      securityProfile: "fapi2",
      tokenEndpointAuthMethod: "private_key_jwt",
      jwks: { keys: [{}] },
      requirePkce: true,
      hasSecret: false,
    };
    const challenge = "a".repeat(43);
    for (const carrier of ["plain", "par", "jar"] as const) {
      expect(
        fapiAuthorizeDecision({
          client,
          carrier,
          codeChallenge: challenge,
          codeChallengeMethod: "S256",
        }).ok,
      ).toBe(false);
    }
    expect(
      fapiAuthorizeDecision({
        client,
        carrier: "par-jar",
        codeChallenge: challenge,
        codeChallengeMethod: "S256",
      }).ok,
    ).toBe(true);
    expect(
      fapiAuthorizeDecision({
        client,
        carrier: "par-jar",
        codeChallenge: challenge,
        codeChallengeMethod: "plain",
      }).ok,
    ).toBe(false);
    expect(fapiTokenDecision({ client, dpopJkt: null })).toMatchObject({
      ok: false,
      error: "invalid_dpop_proof",
    });
    expect(fapiTokenDecision({ client, dpopJkt: "thumbprint" }).ok).toBe(true);
  });
});

/**
 * Exit-A consolidation vectors: the same pinned values asserted in
 * crates/rout-crypto-core (hash/token_mint/dpop_verify/prf_kdf/
 * envelope/pades_ers unit tests), computed here through the live TS
 * implementations. If either side changes a derivation, one of the
 * two suites goes red — the Rust core cannot silently diverge from
 * the TS it consolidates.
 */

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

describe("rout-crypto-core Exit-A consolidation vectors", () => {
  it("token mint/hash stored forms match the Rust core", async () => {
    expect(await hashToken("rout-test-token")).toBe("HKryqm+4bIDJ0bXVv0kai4iNw4ggEzbLWYUGhZgIQ1Q=");
    const stored = await hashSessionToken("abcdefghijklmnopqrstuvwxyz012345");
    expect(stored).toBe("sha256:ZTuxJF6Cj82k-lP81aPe9b12VOZR9UtBMrc9dOZENcQ");
    expect(isStoredSessionToken(stored)).toBe(true);
    expect(await storedSessionToken(stored)).toBe(stored);
  });

  it("DPoP thumbprint/ath/htu match the Rust core", () => {
    expect(jwkThumbprint("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")).toBe(
      "ogRZbCR5KTrPFCAfuYmCMwj0w7Yuk3Lr6YWQWfpkbf0",
    );
    expect(accessTokenHash("rout-test-token")).toBe("HKryqm-4bIDJ0bXVv0kai4iNw4ggEzbLWYUGhZgIQ1Q");
    expect(normalizeHtu("HTTPS://Rout.BE:443/oauth/token?x=1#frag")).toBe(
      "https://rout.be/oauth/token",
    );
    expect(normalizeHtu("https://rout.be/Ledger")).toBe("https://rout.be/Ledger");
    expect(normalizeHtu("https://user@rout.be/a")).toBeNull();
  });

  it("WebAuthn-PRF guest derivation matches the Rust core", () => {
    const cred = "AAAAAAAAAAAAAAAAAAAAAA";
    const prf = Uint8Array.from({ length: 32 }, (_, i) => i);
    const secrets = deriveGuestSecrets({ credentialId: cred, prf });
    expect(secrets.scope).toBe("f1081942af27221c4052eab76e6f964952dea54e43ea065b6f06f27eb68a35d7");
    expect(guestScope(cred)).toBe(secrets.scope);
    expect(hex(secrets.masterSeed)).toBe(
      "98fbad7939f6d527f663df5214fe2acd836f0276bc6cf230c86d6ab925565d2f",
    );
    expect(hex(secrets.skGuest)).toBe(
      "b2260281a9a8ad4017634989d42be8ec4e696fad52b613f96eae3d86156ae724",
    );
    expect(hex(secrets.storageKey)).toBe(
      "80bc6f30d81b33c919ed7443d5034dc3e3f7710eef6ab079678eec13bf6c2b16",
    );
    expect(hex(GUEST_PRF_SALT)).toBe(
      "aba93aafdd20bbc88d2e48472aaf23215aa6a92c207dbbe7dae35a4d5cd6b952",
    );
  });

  it("RVE1 kid and ERS tree root match the Rust core", () => {
    expect(hex(keyId(new Uint8Array(1600).fill(0x22)))).toBe("37a8565a6234f3338908d64d419a9bdf");
    const enc = new TextEncoder();
    const leaves = ["a", "b", "c", "d"].map((d) => sha256(enc.encode(d)));
    for (let index = 0; index < 4; index++) {
      const { reducedHashTree, root } = buildReducedHashTree("sha256", leaves, index);
      expect(hex(root)).toBe("4c6aae040ffada3d02598207b8485fcbe161c03f4cb3f660e4d341e7496ff3b2");
      expect(hex(reducedHashTreeRoot("sha256", leaves[index]!, reducedHashTree))).toBe(hex(root));
    }
  });
});
