// @vitest-environment node
import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa44, ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  SIGNATURE_TYPE_COSIGNATURE,
  SIGNATURE_TYPE_LOG,
  appendSignatureLine,
  cosignCheckpoint,
  leafHash,
  makeVerifierKey,
  merkleRoot,
  signCheckpoint,
  utf8,
  verifyCheckpoint,
  type Checkpoint,
} from "./tlog";
import {
  cosignCheckpointMldsa44,
  cosignCheckpointRoutMldsa65,
  cosignedSubtreeMessage,
  encodePqVerifierKey,
  hybridLogPublicKeys,
  makeMldsa44VerifierKey,
  makeRoutMldsa65VerifierKey,
  signHybridCheckpoint,
  verifyHybridCheckpoint,
} from "./tlog-pq";

// TEST ONLY seeds.
const seed = (label: string) => sha256(utf8(`rout tlog-pq TEST ONLY: ${label}`));
const ORIGIN = "rout.be/log";
const ED_SEED = seed("log-ed25519");
const PQ_SEED = seed("log-ml-dsa-65");
const WITNESS_ED = seed("witness-ed25519");
const NOW = 1_800_000_000;
const checkpoint: Checkpoint = {
  origin: ORIGIN,
  treeSize: 3,
  rootHash: merkleRoot([leafHash(utf8("a")), leafHash(utf8("b")), leafHash(utf8("c"))]),
  extensionLines: [],
};
const logKey = makeVerifierKey(ORIGIN, SIGNATURE_TYPE_LOG, ed25519.getPublicKey(ED_SEED));
const pqPub = hybridLogPublicKeys({ ed25519Seed: ED_SEED, mldsa65Seed: PQ_SEED }).mldsa65;
const pqCosigner = makeRoutMldsa65VerifierKey(ORIGIN, pqPub);
const policy = {
  origin: ORIGIN,
  logKey,
  mldsa65Cosigners: [pqCosigner],
  nowSeconds: NOW,
  maxAgeSeconds: 3600,
};

describe("hybrid checkpoint (Ed25519 + ML-DSA-65, both required)", () => {
  it("signs and verifies; vkey carries the 0xff ROUT identifier", () => {
    const note = signHybridCheckpoint(
      checkpoint,
      { ed25519Seed: ED_SEED, mldsa65Seed: PQ_SEED },
      NOW,
    );
    const verified = verifyHybridCheckpoint(note, policy);
    expect(verified.checkpoint.treeSize).toBe(3);
    expect(verified.mldsa65Cosignatures).toEqual([{ name: ORIGIN, timestamp: NOW }]);
    expect(encodePqVerifierKey(pqCosigner)).toContain(`${ORIGIN}+`);
  });

  it("rejects the legacy Ed25519-only checkpoint as a downgrade", () => {
    let legacy = signCheckpoint(checkpoint, ED_SEED);
    legacy = appendSignatureLine(
      legacy,
      cosignCheckpoint(checkpoint, "w.example/w", WITNESS_ED, NOW),
    );
    // Legacy path still verifies when named explicitly…
    const witnessKey = makeVerifierKey(
      "w.example/w",
      SIGNATURE_TYPE_COSIGNATURE,
      ed25519.getPublicKey(WITNESS_ED),
    );
    expect(
      verifyCheckpoint(legacy, { origin: ORIGIN, logKey, witnesses: [witnessKey], quorum: 1 })
        .checkpoint.treeSize,
    ).toBe(3);
    // …but the hybrid profile refuses it.
    expect(() => verifyHybridCheckpoint(legacy, policy)).toThrow(/downgrade/);
  });

  it("rejects tampered root, wrong PQ key, stale cosignature and extension lines", () => {
    const note = signHybridCheckpoint(
      checkpoint,
      { ed25519Seed: ED_SEED, mldsa65Seed: PQ_SEED },
      NOW,
    );
    const otherPub = ml_dsa65.keygen(seed("other")).publicKey;
    expect(() =>
      verifyHybridCheckpoint(note, {
        ...policy,
        mldsa65Cosigners: [makeRoutMldsa65VerifierKey(ORIGIN, otherPub)],
      }),
    ).toThrow(/downgrade/);
    expect(() => verifyHybridCheckpoint(note, { ...policy, nowSeconds: NOW + 7200 })).toThrow(
      /downgrade/,
    );
    const forked: Checkpoint = {
      ...checkpoint,
      rootHash: merkleRoot([leafHash(utf8("x"))]),
      treeSize: 1,
    };
    const forkedNote = signHybridCheckpoint(
      forked,
      { ed25519Seed: ED_SEED, mldsa65Seed: seed("attacker") },
      NOW,
    );
    expect(() => verifyHybridCheckpoint(forkedNote, policy)).toThrow(/downgrade/);
    expect(() =>
      signHybridCheckpoint(
        { ...checkpoint, extensionLines: ["ext"] },
        { ed25519Seed: ED_SEED, mldsa65Seed: PQ_SEED },
        NOW,
      ),
    ).toThrow(/extension/);
    expect(() => verifyHybridCheckpoint(note, { ...policy, pqQuorum: 0 })).toThrow(/at least 1/);
  });
});

describe("standard C2SP ML-DSA-44 cosignature (type 0x06)", () => {
  it("cosigns the CosignedSubtree struct and verifies under hybrid policy", () => {
    const witnessSeed = seed("witness-ml-dsa-44");
    const witnessPub = ml_dsa44.keygen(witnessSeed).publicKey;
    // Message layout: label, len-prefixed name, u64 time, len-prefixed origin, u64 0, u64 size, root.
    const message = cosignedSubtreeMessage(checkpoint, "w.example/w", NOW);
    expect(new TextDecoder().decode(message.slice(0, 11))).toBe("subtree/v1\n");
    expect(message[11]).toBe(0);
    expect(message[12]).toBe("w.example/w".length);
    expect(message.slice(-32)).toEqual(checkpoint.rootHash);

    let note = signHybridCheckpoint(
      checkpoint,
      { ed25519Seed: ED_SEED, mldsa65Seed: PQ_SEED },
      NOW,
    );
    note = appendSignatureLine(
      note,
      cosignCheckpointMldsa44(checkpoint, "w.example/w", witnessSeed, NOW),
    );
    const verified = verifyHybridCheckpoint(note, {
      ...policy,
      mldsa44Cosigners: [makeMldsa44VerifierKey("w.example/w", witnessPub)],
    });
    expect(verified.mldsa44Cosignatures).toEqual([{ name: "w.example/w", timestamp: NOW }]);

    // A 0x06 line from a different key does not satisfy a pinned quorum.
    const attackerNote = appendSignatureLine(
      signHybridCheckpoint(checkpoint, { ed25519Seed: ED_SEED, mldsa65Seed: PQ_SEED }, NOW),
      cosignCheckpointMldsa44(checkpoint, "w.example/w", seed("attacker-44"), NOW),
    );
    expect(() =>
      verifyHybridCheckpoint(attackerNote, {
        ...policy,
        mldsa44Cosigners: [makeMldsa44VerifierKey("w.example/w", witnessPub)],
      }),
    ).toThrow(/ML-DSA-44 quorum/);
    // ML-DSA-65 line helper is distinct from the 0x06 form.
    const line65 = cosignCheckpointRoutMldsa65(checkpoint, ORIGIN, PQ_SEED, NOW);
    expect(line65.signature.length).toBe(8 + 3309);
  });
});
