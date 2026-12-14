// @vitest-environment node
import { describe, expect, it } from "vitest";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { makeTestTsa, TEST_POLICY_OID } from "@/test/evidence-fixtures";
import {
  buildTimeStampRequest,
  digest,
  requestTimeStamp,
  verifyTimeStampResponse,
  verifyTimeStampToken,
} from "./rfc3161";
import {
  buildReducedHashTree,
  createEvidenceRecord,
  parseEvidenceRecord,
  reducedHashTreeRoot,
  renewHashTree,
  renewTimestamp,
  verifyEvidenceRecord,
} from "./ers";

const enc = new TextEncoder();
const NOW = new Date("2026-12-14T12:00:00Z");
const tsaEd = makeTestTsa("ed25519", 21);
const tsaPq = makeTestTsa("ml-dsa-65", 23);
const trusted = [tsaEd.spkiSha256, tsaPq.spkiSha256];

describe("RFC 3161 timestamp verification", () => {
  it("verifies Ed25519 and ML-DSA-65 TSA tokens against pinned SPKIs", async () => {
    const data = enc.encode("checkpoint bytes");
    for (const tsa of [tsaEd, tsaPq]) {
      const token = tsa.mint({
        hashAlgorithm: "sha256",
        digest: sha256(data),
        nonce: 99n,
        genTime: NOW,
      });
      const verified = await verifyTimeStampToken(token, {
        expectedHashAlgorithm: "sha256",
        expectedDigest: sha256(data),
        expectedNonce: 99n,
        policyOid: TEST_POLICY_OID,
        trustedSpkiSha256: trusted,
        now: NOW,
      });
      expect(verified.genTime).toEqual(NOW);
      expect(verified.tsaSpkiSha256).toBe(tsa.spkiSha256);
    }
  });

  it("rejects wrong imprint, nonce, policy, unpinned TSA and tampered token", async () => {
    const data = enc.encode("evidence");
    const token = tsaEd.mint({
      hashAlgorithm: "sha256",
      digest: sha256(data),
      nonce: 7n,
      genTime: NOW,
    });
    const base = {
      expectedHashAlgorithm: "sha256" as const,
      expectedDigest: sha256(data),
      trustedSpkiSha256: trusted,
      now: NOW,
    };
    await expect(
      verifyTimeStampToken(token, { ...base, expectedDigest: sha256(enc.encode("other")) }),
    ).rejects.toThrow(/imprint/);
    await expect(verifyTimeStampToken(token, { ...base, expectedNonce: 8n })).rejects.toThrow(
      /nonce/,
    );
    await expect(verifyTimeStampToken(token, { ...base, policyOid: "1.2.3.9" })).rejects.toThrow(
      /policy/,
    );
    await expect(
      verifyTimeStampToken(token, { ...base, trustedSpkiSha256: [tsaPq.spkiSha256] }),
    ).rejects.toThrow(/pinned/);
    const tampered = token.slice();
    tampered[tampered.length - 10] ^= 0xff;
    await expect(verifyTimeStampToken(tampered, base)).rejects.toThrow();
    await expect(verifyTimeStampToken(token, { ...base, trustedSpkiSha256: [] })).rejects.toThrow(
      /pinned/,
    );
  });

  it("client builds a request, refuses http/redirects, verifies the reply", async () => {
    const data = enc.encode("client evidence");
    const requestDer = buildTimeStampRequest({
      hashAlgorithm: "sha256",
      digest: sha256(data),
      nonce: 5n,
    });
    expect(requestDer[0]).toBe(0x30);
    let seenContentType = "";
    const fetchImpl = (async (_url: unknown, init?: RequestInit) => {
      seenContentType = String((init?.headers as Record<string, string>)["content-type"]);
      expect(init?.redirect).toBe("error");
      return new Response(
        tsaPq.respond({
          hashAlgorithm: "sha256",
          digest: sha256(data),
          nonce: 5n,
          genTime: NOW,
        }) as BodyInit,
        { status: 200, headers: { "content-type": "application/timestamp-reply" } },
      );
    }) as typeof fetch;
    const verified = await requestTimeStamp({
      url: "https://tsa.example.invalid/timestamp",
      expectedHashAlgorithm: "sha256",
      expectedDigest: sha256(data),
      nonce: 5n,
      trustedSpkiSha256: trusted,
      now: NOW,
      fetchImpl,
    });
    expect(seenContentType).toBe("application/timestamp-query");
    expect(verified.signatureAlgorithmOid).toBe("2.16.840.1.101.3.4.3.18");
    await expect(
      requestTimeStamp({
        url: "http://tsa.example.invalid/",
        expectedHashAlgorithm: "sha256",
        expectedDigest: sha256(data),
        trustedSpkiSha256: trusted,
        fetchImpl,
      }),
    ).rejects.toThrow(/https/);
    // Granted status without token / rejection status both fail closed.
    const { seq, int } = await import("@/lib/sign/pades/der");
    await expect(
      verifyTimeStampResponse(seq(seq(int(2))), {
        expectedHashAlgorithm: "sha256",
        expectedDigest: sha256(data),
        trustedSpkiSha256: trusted,
        now: NOW,
      }),
    ).rejects.toThrow(/rejected/);
  });
});

describe("RFC 4998 evidence records", () => {
  it("reduced hash tree proves each leaf of a group (RFC example shape)", () => {
    const leaves = ["d1", "d2", "d3", "d4", "d5"].map((s) => sha256(enc.encode(s)));
    for (let i = 0; i < leaves.length; i++) {
      const { reducedHashTree, root } = buildReducedHashTree("sha256", leaves, i);
      expect(reducedHashTreeRoot("sha256", leaves[i]!, reducedHashTree)).toEqual(root);
      expect(() =>
        reducedHashTreeRoot("sha256", sha256(enc.encode("forged")), reducedHashTree),
      ).toThrow(/member/);
    }
  });

  it("initial record + timestamp renewal + hash-tree renewal verify as one chain", async () => {
    const docs = [
      enc.encode("signed pdf v1"),
      enc.encode("signature metadata"),
      enc.encode("audit note"),
    ];
    let clock = NOW;
    const stamp = async ({
      hashAlgorithm,
      digest: root,
    }: {
      hashAlgorithm: "sha256" | "sha512";
      digest: Uint8Array;
    }) => {
      clock = new Date(clock.getTime() + 60_000);
      return tsaPq.mint({ hashAlgorithm, digest: root, genTime: clock });
    };
    const initial = await createEvidenceRecord({
      dataObjects: docs,
      objectIndex: 0,
      hashAlgorithm: "sha256",
      stamp,
      trustedSpkiSha256: trusted,
      now: new Date(NOW.getTime() + 3600_000),
    });
    const renewed = await renewTimestamp({
      record: initial,
      stamp,
      trustedSpkiSha256: trusted,
      now: new Date(NOW.getTime() + 3600_000),
    });
    const rehashed = await renewHashTree({
      record: renewed,
      dataObject: docs[0]!,
      newHashAlgorithm: "sha512",
      stamp,
      trustedSpkiSha256: trusted,
      now: new Date(NOW.getTime() + 3600_000),
    });
    // DER round-trip, then full verification from bytes alone.
    const parsed = parseEvidenceRecord(rehashed.der);
    expect(parsed.sequence.map((chain) => chain.length)).toEqual([2, 1]);
    expect(parsed.digestAlgorithms).toEqual(["sha256", "sha512"]);
    const verified = await verifyEvidenceRecord({
      record: rehashed.der,
      dataObject: docs[0]!,
      trustedSpkiSha256: trusted,
      now: new Date(clock.getTime() + 60_000),
    });
    expect(verified.chains).toBe(2);
    expect(verified.stamps).toBe(3);
    expect(verified.latestTime.getTime()).toBeGreaterThan(verified.initialTime.getTime());
    // Wrong data object and unpinned TSA both fail.
    await expect(
      verifyEvidenceRecord({
        record: rehashed.der,
        dataObject: docs[1]!,
        trustedSpkiSha256: trusted,
        now: new Date(clock.getTime() + 60_000),
      }),
    ).rejects.toThrow();
    await expect(
      verifyEvidenceRecord({
        record: rehashed.der,
        dataObject: docs[0]!,
        trustedSpkiSha256: [tsaEd.spkiSha256],
        now: new Date(clock.getTime() + 60_000),
      }),
    ).rejects.toThrow(/pinned/);
    // Tampered DER fails.
    const tampered = rehashed.der.slice();
    tampered[40] ^= 0x01;
    await expect(
      verifyEvidenceRecord({
        record: tampered,
        dataObject: docs[0]!,
        trustedSpkiSha256: trusted,
        now: new Date(clock.getTime() + 60_000),
      }),
    ).rejects.toThrow();
    expect(digest("sha512", docs[0]!)).toEqual(sha512(docs[0]!));
  });
});
