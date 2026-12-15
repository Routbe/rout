// @vitest-environment node
import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha2.js";
import { makeTestSignerCert, makeTestTsa } from "@/test/evidence-fixtures";
import { digest } from "@/lib/evidence/rfc3161";
import {
  buildHybridPadesCms,
  verifyHybridPadesCms,
  verifyPadesDocumentTimestamp,
} from "./hybrid-lta";

const enc = new TextEncoder();
const NOW = new Date("2026-12-14T12:00:00Z");
const edCert = makeTestSignerCert("ed25519", 31);
const pqCert = makeTestSignerCert("ml-dsa-65", 37);
const tsa = makeTestTsa("ml-dsa-65", 41);
const byteRangeDigest = sha256(enc.encode("pdf byte range contents"));

async function buildCms() {
  return buildHybridPadesCms({
    hashAlgorithm: "sha256",
    byteRangeDigest,
    signingTime: NOW,
    key: {
      ed25519CertificateDer: edCert.certDer,
      ed25519Seed: edCert.seed,
      mldsa65CertificateDer: pqCert.certDer,
      mldsa65Seed: pqCert.seed,
    },
    signatureTimestamps: async (_signer, signatureDigest) =>
      tsa.mint({ hashAlgorithm: "sha256", digest: signatureDigest, genTime: NOW }),
  });
}

describe("hybrid PAdES-LTA CMS profile", () => {
  it("both signers + signature timestamps verify; document timestamp verifies", async () => {
    const cms = await buildCms();
    const verified = await verifyHybridPadesCms(cms, {
      hashAlgorithm: "sha256",
      byteRangeDigest,
      trustedSignerSpkiSha256: [edCert.spkiSha256, pqCert.spkiSha256],
      trustedTsaSpkiSha256: [tsa.spkiSha256],
      now: NOW,
    });
    expect(verified.signers.map((s) => s.algorithm).sort()).toEqual(["Ed25519", "ML-DSA-65"]);
    expect(
      verified.signers.every((s) => s.signatureTimestamp.genTime.getTime() === NOW.getTime()),
    ).toBe(true);

    const docDigest = digest("sha256", enc.encode("whole pdf file bytes"));
    const docToken = tsa.mint({ hashAlgorithm: "sha256", digest: docDigest, genTime: NOW });
    const docVerified = await verifyPadesDocumentTimestamp(docToken, {
      hashAlgorithm: "sha256",
      documentDigest: docDigest,
      trustedTsaSpkiSha256: [tsa.spkiSha256],
      now: NOW,
    });
    expect(docVerified.genTime).toEqual(NOW);
  });

  it("rejects wrong ByteRange digest, unpinned signer and tampered CMS", async () => {
    const cms = await buildCms();
    const base = {
      hashAlgorithm: "sha256" as const,
      byteRangeDigest,
      trustedSignerSpkiSha256: [edCert.spkiSha256, pqCert.spkiSha256],
      trustedTsaSpkiSha256: [tsa.spkiSha256],
      now: NOW,
    };
    await expect(
      verifyHybridPadesCms(cms, { ...base, byteRangeDigest: sha256(enc.encode("other pdf")) }),
    ).rejects.toThrow(/signedAttrs|messageDigest/);
    await expect(
      verifyHybridPadesCms(cms, { ...base, trustedSignerSpkiSha256: [edCert.spkiSha256] }),
    ).rejects.toThrow(/pinned/);
    await expect(
      verifyHybridPadesCms(cms, { ...base, trustedTsaSpkiSha256: [edCert.spkiSha256] }),
    ).rejects.toThrow(/pinned/);
    const tampered = cms.slice();
    tampered[tampered.length - 100] ^= 0xff;
    await expect(verifyHybridPadesCms(tampered, base)).rejects.toThrow();
  });
});
