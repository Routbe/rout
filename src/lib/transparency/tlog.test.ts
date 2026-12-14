// @vitest-environment node
import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  CheckpointVerifier,
  SIGNATURE_TYPE_COSIGNATURE,
  SIGNATURE_TYPE_LOG,
  TransparencyLog,
  Witness,
  appendSignatureLine,
  base64Decode,
  base64Encode,
  consistencyProof,
  cosignCheckpoint,
  decodeAnchorEntry,
  decodeEntryBundle,
  emptyTreeRoot,
  encodeAddCheckpointRequest,
  encodeAnchorEntry,
  encodeEntryBundle,
  encodeVerifierKey,
  entryBundlePath,
  formatSignatureLine,
  inclusionProof,
  leafHash,
  makeVerifierKey,
  merkleRoot,
  parseAddCheckpointRequest,
  parseSignedCheckpoint,
  parseSignedNote,
  parseTilePath,
  parseVerifierKey,
  signCheckpoint,
  tileHashes,
  tilePath,
  tileResourcesForSize,
  toHex,
  utf8,
  validateAnchorEntry,
  verifyCheckpoint,
  verifyConsistencyProof,
  verifyInclusionProof,
  type AnchorEntry,
  type CheckpointPolicy,
} from "./tlog";

/**
 * TEST-ONLY key fixtures. These seeds are derived from public strings in
 * this file, are known to every reader, and must never be used outside
 * tests. No production key material exists in this module or its tests.
 */
function testKey(label: string): Uint8Array {
  return sha256(utf8(`rout tlog TEST ONLY key fixture: ${label}`));
}

const ORIGIN = "rout.be/log";
const LOG_SECRET = testKey("log");
const WITNESS1_SECRET = testKey("witness-1");
const WITNESS2_SECRET = testKey("witness-2");
const ATTACKER_SECRET = testKey("attacker");

function logVerifierKey() {
  return makeVerifierKey(ORIGIN, SIGNATURE_TYPE_LOG, ed25519.getPublicKey(LOG_SECRET));
}
function witnessVerifierKey(name: string, secret: Uint8Array) {
  return makeVerifierKey(name, SIGNATURE_TYPE_COSIGNATURE, ed25519.getPublicKey(secret));
}
function policy(overrides: Partial<CheckpointPolicy> = {}): CheckpointPolicy {
  return {
    origin: ORIGIN,
    logKey: logVerifierKey(),
    witnesses: [
      witnessVerifierKey("witness1.example/w", WITNESS1_SECRET),
      witnessVerifierKey("witness2.example/w", WITNESS2_SECRET),
    ],
    quorum: 2,
    nowSeconds: 1_800_000_000,
    maxAgeSeconds: 3600,
    ...overrides,
  };
}

function schemaEntry(version: number): AnchorEntry {
  const hash = (n: number) => `sha256:${toHex(sha256(utf8(`schema-${n}`)))}`;
  return {
    type: "schema-chain-hash",
    schemaVersion: version,
    chainHash: hash(version),
    previousChainHash: hash(version - 1),
  };
}

function filledLog(count: number): TransparencyLog {
  const log = new TransparencyLog(ORIGIN);
  for (let i = 1; i <= count; i++) log.append(schemaEntry(i));
  return log;
}

/** Sign + cosign (both witnesses) a checkpoint of `log` at `size`. */
function cosignedCheckpoint(log: TransparencyLog, size: number = log.size): string {
  const checkpoint = log.checkpoint(size);
  let note = signCheckpoint(checkpoint, LOG_SECRET);
  note = appendSignatureLine(
    note,
    cosignCheckpoint(checkpoint, "witness1.example/w", WITNESS1_SECRET, 1_800_000_000),
  );
  note = appendSignatureLine(
    note,
    cosignCheckpoint(checkpoint, "witness2.example/w", WITNESS2_SECRET, 1_800_000_100),
  );
  return note;
}

describe("RFC 6962 hashing and known vectors", () => {
  it("empty-tree root is SHA-256 of the empty string", () => {
    expect(toHex(emptyTreeRoot())).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    expect(toHex(merkleRoot([]))).toBe(toHex(emptyTreeRoot()));
  });

  it("leaf hash domain-separates with 0x00", () => {
    // SHA-256(0x00) — independently known digest.
    expect(toHex(leafHash(new Uint8Array(0)))).toBe(
      "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    );
  });

  it("verifies the C2SP signed-note specification example", () => {
    // Test vector from c2sp.org/signed-note@v1.1.0 (verifier key + note).
    const vkey = parseVerifierKey(
      "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k",
    );
    expect(vkey.signatureType).toBe(SIGNATURE_TYPE_LOG);
    const note = parseSignedNote(
      "This is an example message.\n\n" +
        "— example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n",
    );
    expect(note.text).toBe("This is an example message.\n");
    expect(note.signatures).toHaveLength(1);
    expect(toHex(note.signatures[0]!.keyId)).toBe("530d903a");
    expect(
      ed25519.verify(note.signatures[0]!.signature, utf8(note.text), vkey.publicKey, {
        zip215: false,
      }),
    ).toBe(true);
  });

  it("canonical base64 round-trips and rejects non-canonical forms", () => {
    for (const bytes of [utf8("f"), utf8("fo"), utf8("foo"), sha256(utf8("x"))]) {
      expect(base64Decode(base64Encode(bytes))).toEqual(bytes);
    }
    expect(() => base64Decode("Zg")).toThrow(); // missing padding
    expect(() => base64Decode("Zh==")).toThrow(); // non-canonical trailing bits
    expect(() => base64Decode("Zg==\n")).toThrow();
    expect(() => base64Decode("")).toThrow();
  });
});

describe("inclusion and consistency proofs (exhaustive small trees)", () => {
  it("every inclusion proof verifies for sizes 1..64, tampering fails", () => {
    const log = filledLog(64);
    const hashes = log.leafHashes();
    for (let size = 1; size <= 64; size++) {
      const root = log.rootHash(size);
      for (let index = 0; index < size; index++) {
        const proof = inclusionProof(hashes, index, size);
        expect(
          verifyInclusionProof({ leafHash: hashes[index]!, index, treeSize: size, proof, rootHash: root }),
        ).toBe(true);
        // Wrong index, wrong leaf, and truncated/extended proofs must fail.
        if (size > 1) {
          expect(
            verifyInclusionProof({
              leafHash: hashes[index]!,
              index: (index + 1) % size,
              treeSize: size,
              proof,
              rootHash: root,
            }),
          ).toBe(false);
        }
        if (proof.length > 0) {
          const tampered = proof.map((h) => h.slice());
          tampered[0]![0] ^= 0x01;
          expect(
            verifyInclusionProof({ leafHash: hashes[index]!, index, treeSize: size, proof: tampered, rootHash: root }),
          ).toBe(false);
          expect(
            verifyInclusionProof({
              leafHash: hashes[index]!,
              index,
              treeSize: size,
              proof: proof.slice(1),
              rootHash: root,
            }),
          ).toBe(false);
        }
      }
    }
  });

  it("every consistency proof verifies for 0 <= first <= second <= 64", () => {
    const log = filledLog(64);
    const hashes = log.leafHashes();
    for (let second = 0; second <= 64; second++) {
      for (let first = 0; first <= second; first++) {
        const proof = consistencyProof(hashes, first, second);
        expect(
          verifyConsistencyProof({
            firstSize: first,
            firstRootHash: log.rootHash(first),
            secondSize: second,
            secondRootHash: log.rootHash(second),
            proof,
          }),
        ).toBe(true);
        if (proof.length > 0) {
          const tampered = proof.map((h) => h.slice());
          tampered[tampered.length - 1]![31] ^= 0x80;
          expect(
            verifyConsistencyProof({
              firstSize: first,
              firstRootHash: log.rootHash(first),
              secondSize: second,
              secondRootHash: log.rootHash(second),
              proof: tampered,
            }),
          ).toBe(false);
        }
      }
    }
  });

  it("a forked history has no valid consistency proof (split view)", () => {
    const honest = filledLog(20);
    const fork = new TransparencyLog(ORIGIN);
    for (let i = 1; i <= 10; i++) fork.append(schemaEntry(i));
    for (let i = 11; i <= 30; i++) fork.append(schemaEntry(1000 + i)); // rewritten tail
    // Proof generated inside the fork cannot link honest@20 to fork@30.
    const forkProof = fork.consistencyProof(20, 30);
    expect(
      verifyConsistencyProof({
        firstSize: 20,
        firstRootHash: honest.rootHash(20),
        secondSize: 30,
        secondRootHash: fork.rootHash(30),
        proof: forkProof,
      }),
    ).toBe(false);
    // Inclusion of a rewritten leaf against the honest root fails.
    expect(
      verifyInclusionProof({
        leafHash: fork.leafHashes()[15]!,
        index: 15,
        treeSize: 20,
        proof: fork.inclusionProof(15, 20),
        rootHash: honest.rootHash(20),
      }),
    ).toBe(false);
  });
});

describe("tlog-tiles layout", () => {
  it("encodes tile paths canonically (spec example: 1234067 → x001/x234/067)", () => {
    expect(tilePath(0, 1234067)).toBe("tile/0/x001/x234/067");
    expect(tilePath(1, 0, 17)).toBe("tile/1/000.p/17");
    expect(entryBundlePath(2)).toBe("tile/entries/002");
    expect(parseTilePath("tile/0/x001/x234/067")).toEqual({
      kind: "tile", level: 0, index: 1234067, width: 256,
    });
    expect(parseTilePath("tile/entries/000.p/112")).toEqual({
      kind: "entries", level: 0, index: 0, width: 112,
    });
    for (const bad of [
      "tile/0/1", "tile/0/001.p/256", "tile/0/001.p/0", "tile/64/000",
      "tile/01/000", "tile/0/x000/001", "tile/entries/000.p/01", "../tile/0/000",
    ]) {
      expect(() => parseTilePath(bad), bad).toThrow();
    }
  });

  it("resource set for 70,000 leaves matches the spec example shape", () => {
    const resources = tileResourcesForSize(70_000);
    const byPath = new Map(resources.map((r) => [r.path, r]));
    // 273 full level-0 tiles + partial width 112; 1 full level-1 + partial 17;
    // partial level-2 width 1 (c2sp.org/tlog-tiles@v1.0.0, Partial Tiles).
    expect(resources.filter((r) => r.level === 0 && r.width === 256 && r.path.startsWith("tile/0/"))).toHaveLength(273);
    expect(byPath.get("tile/0/273.p/112")?.width).toBe(112);
    expect(byPath.has("tile/1/000")).toBe(true);
    expect(byPath.get("tile/1/001.p/17")?.width).toBe(17);
    expect(byPath.get("tile/2/000.p/1")?.width).toBe(1);
  });

  it("tiles and bundles reconstruct the root and entries at boundary sizes", () => {
    for (const size of [1, 255, 256, 257, 511, 512, 700]) {
      const log = filledLog(size);
      const resources = log.staticResources(LOG_SECRET);
      const checkpoint = parseSignedCheckpoint(
        new TextDecoder().decode(resources.get("checkpoint")),
      ).checkpoint;
      expect(checkpoint.treeSize).toBe(size);
      expect(checkpoint.rootHash).toEqual(log.rootHash());
      // Every level-0 tile hash equals the leaf hash of its entry; bundles
      // decode to exactly the allowlisted entries.
      const hashes = log.leafHashes();
      for (const resource of tileResourcesForSize(size)) {
        const bytes = resources.get(resource.path)!;
        if (resource.path.startsWith("tile/entries/")) {
          const entries = decodeEntryBundle(bytes, resource.width);
          entries.forEach((encoded, i) => {
            const index = resource.index * 256 + i;
            expect(decodeAnchorEntry(encoded)).toEqual(schemaEntry(index + 1));
            expect(leafHash(encoded)).toEqual(hashes[index]);
          });
        } else {
          expect(bytes.length).toBe(resource.width * 32);
          expect(bytes).toEqual(tileHashes(hashes, resource.level, resource.index));
        }
      }
      // Root from level-0 tiles alone (monitor reconstruction).
      const leafHashesFromTiles: Uint8Array[] = [];
      for (const resource of tileResourcesForSize(size)) {
        if (!resource.path.startsWith("tile/0/")) continue;
        const bytes = resources.get(resource.path)!;
        for (let i = 0; i < resource.width; i++) {
          leafHashesFromTiles.push(bytes.slice(i * 32, (i + 1) * 32));
        }
      }
      expect(merkleRoot(leafHashesFromTiles)).toEqual(log.rootHash());
    }
  });

  it("entry bundles reject truncation, oversize, and width mismatch", () => {
    const bundle = encodeEntryBundle([utf8("a"), utf8("bc")]);
    expect(decodeEntryBundle(bundle)).toEqual([utf8("a"), utf8("bc")]);
    expect(() => decodeEntryBundle(bundle.slice(0, -1))).toThrow();
    expect(() => decodeEntryBundle(bundle, 3)).toThrow();
    expect(() => encodeEntryBundle([new Uint8Array(65_536)])).toThrow();
  });
});

describe("allowlisted public-anchor entries (fail-closed, no user data)", () => {
  const digest = `sha256:${"a".repeat(64)}`;
  it("accepts exactly the six public anchor types and round-trips", () => {
    const entries: AnchorEntry[] = [
      { type: "release-digest", version: "1.2.3", digest, commit: "b".repeat(40) },
      { type: "jwks-key-rotation", kid: "rout-2026-12", alg: "EdDSA", thumbprint: digest },
      { type: "dane-key-rotation", name: "id.rout.be", digest },
      { type: "ech-key-rotation", name: "rout.be", configDigest: digest },
      schemaEntry(7),
      {
        type: "audit-chain-head",
        day: "2026-12-13",
        lastId: 42,
        lastHash: digest,
        rowCount: 42,
        disclosureRoot: digest,
      },
    ];
    for (const entry of entries) {
      expect(decodeAnchorEntry(encodeAnchorEntry(entry))).toEqual(entry);
    }
  });

  it("rejects unknown types, extra fields, and user-data-shaped values", () => {
    const bad: unknown[] = [
      { type: "user-profile", handle: "someone" },
      { type: "release-digest", version: "1.0.0", digest, commit: "b".repeat(40), note: "free text" },
      { type: "release-digest", version: "1.0.0", digest: "sha256:XYZ", commit: "b".repeat(40) },
      { type: "jwks-key-rotation", kid: "k", alg: "HS256", thumbprint: digest },
      { type: "jwks-key-rotation", kid: "user@example.com", alg: "EdDSA", thumbprint: digest },
      { type: "dane-key-rotation", name: "evil.example", digest },
      { type: "ech-key-rotation", name: "rout.be.evil.example", digest },
      { type: "schema-chain-hash", schemaVersion: 0, chainHash: digest, previousChainHash: digest },
      { type: "schema-chain-hash", schemaVersion: 1.5, chainHash: digest, previousChainHash: digest },
      { type: "audit-chain-head", day: "13-12-2026", lastId: 1, lastHash: digest, rowCount: 1, disclosureRoot: digest },
      { type: "audit-chain-head", day: "2026-12-13", lastId: -1, lastHash: digest, rowCount: 1, disclosureRoot: digest },
      { type: "audit-chain-head", day: "2026-12-13", lastId: 1, lastHash: "user@example.com", rowCount: 1, disclosureRoot: digest },
      "release-digest",
      null,
    ];
    for (const entry of bad) {
      expect(() => validateAnchorEntry(entry)).toThrow();
    }
    const log = new TransparencyLog(ORIGIN);
    expect(() => log.append(bad[0] as AnchorEntry)).toThrow();
    expect(log.size).toBe(0);
  });

  it("rejects non-canonical encoded entries", () => {
    const encoded = encodeAnchorEntry(schemaEntry(3));
    const text = new TextDecoder().decode(encoded);
    expect(() => decodeAnchorEntry(utf8(text.replace("schemaVersion=3", "schemaVersion=03")))).toThrow();
    expect(() => decodeAnchorEntry(utf8(text + "extra=1\n"))).toThrow();
    expect(() => decodeAnchorEntry(utf8(text.replace("rout-anchor/v1", "rout-anchor/v2")))).toThrow();
  });
});

describe("signed checkpoints and witness cosignature quorum", () => {
  it("verifies a log-signed, witness-cosigned checkpoint", () => {
    const log = filledLog(10);
    const verified = verifyCheckpoint(cosignedCheckpoint(log), policy());
    expect(verified.checkpoint).toMatchObject({ origin: ORIGIN, treeSize: 10 });
    expect(verified.checkpoint.rootHash).toEqual(log.rootHash());
    expect(verified.cosignatures.map((c) => c.name).sort()).toEqual([
      "witness1.example/w",
      "witness2.example/w",
    ]);
  });

  it("vkey encoding round-trips and rejects mismatched key IDs", () => {
    const key = witnessVerifierKey("witness1.example/w", WITNESS1_SECRET);
    expect(parseVerifierKey(encodeVerifierKey(key))).toEqual(key);
    const tampered = encodeVerifierKey(key).replace(/\+[0-9a-f]{8}\+/, "+00000000+");
    expect(() => parseVerifierKey(tampered)).toThrow();
    expect(() =>
      makeVerifierKey("w.example/w", 0x06, new Uint8Array(1312)),
    ).toThrow(/not implemented/);
  });

  it("rejects tampered root, size, origin, and signatures", () => {
    const log = filledLog(10);
    const note = cosignedCheckpoint(log);
    const lines = note.split("\n");
    const tamperRoot = [...lines];
    tamperRoot[2] = base64Encode(sha256(utf8("forged root")));
    expect(() => verifyCheckpoint(tamperRoot.join("\n"), policy())).toThrow();
    const tamperSize = [...lines];
    tamperSize[1] = "11";
    expect(() => verifyCheckpoint(tamperSize.join("\n"), policy())).toThrow();
    expect(() => verifyCheckpoint(note, policy({ origin: "other.example/log" }))).toThrow();
    // Attacker re-signs the same body: unknown key, log signature missing.
    const attackerNote = signCheckpoint(log.checkpoint(), ATTACKER_SECRET);
    expect(() => verifyCheckpoint(attackerNote, policy())).toThrow(/log signature/);
    // Duplicate signature line for the same key is malformed.
    const sigLine = note.split("\n").filter((l) => l.startsWith("— "))[0]!;
    expect(() => verifyCheckpoint(note + sigLine + "\n", policy())).toThrow(/duplicate/);
  });

  it("enforces quorum, distinct witness keys, and cosignature freshness", () => {
    const log = filledLog(5);
    const checkpoint = log.checkpoint();
    let oneWitness = signCheckpoint(checkpoint, LOG_SECRET);
    oneWitness = appendSignatureLine(
      oneWitness,
      cosignCheckpoint(checkpoint, "witness1.example/w", WITNESS1_SECRET, 1_800_000_000),
    );
    expect(() => verifyCheckpoint(oneWitness, policy())).toThrow(/quorum/);
    expect(verifyCheckpoint(oneWitness, policy({ quorum: 1 })).cosignatures).toHaveLength(1);
    // Same witness key under two names cannot meet a quorum of 2.
    expect(() =>
      verifyCheckpoint(
        cosignedCheckpoint(log),
        policy({
          witnesses: [
            witnessVerifierKey("witness1.example/w", WITNESS1_SECRET),
            witnessVerifierKey("alias.example/w", WITNESS1_SECRET),
          ],
        }),
      ),
    ).toThrow(/more than once/);
    // Stale cosignatures do not count; future ones beyond skew do not count.
    let stale = signCheckpoint(checkpoint, LOG_SECRET);
    stale = appendSignatureLine(
      stale,
      cosignCheckpoint(checkpoint, "witness1.example/w", WITNESS1_SECRET, 1_800_000_000 - 7200),
    );
    stale = appendSignatureLine(
      stale,
      cosignCheckpoint(checkpoint, "witness2.example/w", WITNESS2_SECRET, 1_800_000_000 + 7200),
    );
    expect(() => verifyCheckpoint(stale, policy())).toThrow(/quorum/);
    // Quorum below 1 is a policy error, never a silent downgrade.
    expect(() => verifyCheckpoint(cosignedCheckpoint(log), policy({ quorum: 0 }))).toThrow();
  });

  it("a cosignature for one checkpoint does not verify for another (replay)", () => {
    const log = filledLog(10);
    const first = cosignedCheckpoint(log, 5);
    const second = cosignedCheckpoint(log, 10);
    const witnessLines = first.split("\n").filter((l) => l.includes("witness"));
    const logOnly = second.split("\n").filter((l) => !l.includes("witness")).join("\n");
    const replayed = logOnly + witnessLines.join("\n") + "\n";
    expect(() => verifyCheckpoint(replayed, policy())).toThrow(/cosignature/);
  });
});

describe("anti-split-view client (CheckpointVerifier)", () => {
  it("advances only through consistency proofs; state unchanged on attack", () => {
    const log = filledLog(30);
    const verifier = new CheckpointVerifier();
    expect(() => verifier.accept(cosignedCheckpoint(log, 10), policy())).toThrow(
      /allowFirstCheckpoint/,
    );
    verifier.accept(cosignedCheckpoint(log, 10), policy(), { allowFirstCheckpoint: true });
    expect(verifier.trusted?.treeSize).toBe(10);
    // Growth without proof, rollback, and same-size fork are all rejected.
    expect(() => verifier.accept(cosignedCheckpoint(log, 20), policy())).toThrow(
      /consistency proof/,
    );
    expect(() => verifier.accept(cosignedCheckpoint(log, 5), policy())).toThrow(/rolled back/);
    const fork = new TransparencyLog(ORIGIN);
    for (let i = 1; i <= 10; i++) fork.append(schemaEntry(500 + i));
    expect(() => verifier.accept(cosignedCheckpoint(fork, 10), policy())).toThrow(/split-view|different root/);
    expect(verifier.trusted?.treeSize).toBe(10);
    expect(verifier.trusted?.rootHash).toEqual(log.rootHash(10));
    // Honest growth with proof succeeds; fork growth with its own proof fails.
    verifier.accept(cosignedCheckpoint(log, 20), policy(), {
      consistencyProof: log.consistencyProof(10, 20),
    });
    const forkBig = new TransparencyLog(ORIGIN);
    // Diverges inside the trusted prefix (leaf 16), then grows past it:
    // no consistency proof can link trusted@20 to this history.
    for (let i = 1; i <= 15; i++) forkBig.append(schemaEntry(i));
    for (let i = 16; i <= 30; i++) forkBig.append(schemaEntry(900 + i));
    expect(() =>
      verifier.accept(cosignedCheckpoint(forkBig, 30), policy(), {
        consistencyProof: forkBig.consistencyProof(20, 30),
      }),
    ).toThrow(/not consistent/);
    expect(verifier.trusted?.treeSize).toBe(20);
  });
});

describe("witness add-checkpoint state machine (tlog-witness)", () => {
  function makeWitness() {
    return new Witness({
      name: "witness1.example/w",
      secretKey: WITNESS1_SECRET,
      logKey: logVerifierKey(),
    });
  }

  it("cosigns consistent checkpoints; 409/422/403/404 on violations", () => {
    const log = filledLog(30);
    const witness = makeWitness();
    const first = encodeAddCheckpointRequest({
      oldSize: 0,
      consistencyProof: [],
      checkpointNote: log.signedCheckpoint(LOG_SECRET, 10),
    });
    expect(parseAddCheckpointRequest(first).oldSize).toBe(0);
    const ok = witness.handleAddCheckpoint(first, 1_800_000_000);
    expect(ok.status).toBe(200);
    if (ok.status === 200) {
      // The returned cosignature line verifies as part of the checkpoint.
      const note = log.signedCheckpoint(LOG_SECRET, 10) + ok.cosignatureLine;
      const verified = verifyCheckpoint(
        note,
        policy({
          witnesses: [witness.verifierKey],
          quorum: 1,
        }),
      );
      expect(verified.cosignatures).toHaveLength(1);
    }
    expect(witness.latest?.treeSize).toBe(10);

    // Stale old size → 409 with the stored size.
    const stale = encodeAddCheckpointRequest({
      oldSize: 0,
      consistencyProof: [],
      checkpointNote: log.signedCheckpoint(LOG_SECRET, 20),
    });
    expect(witness.handleAddCheckpoint(stale, 1_800_000_000)).toEqual({
      status: 409,
      latestSize: 10,
    });

    // Forked growth → 422, state unchanged (split-view refused).
    const fork = new TransparencyLog(ORIGIN);
    // Diverges inside the witness's cosigned prefix (leaf 6 of 10).
    for (let i = 1; i <= 5; i++) fork.append(schemaEntry(i));
    for (let i = 6; i <= 20; i++) fork.append(schemaEntry(700 + i));
    const forked = encodeAddCheckpointRequest({
      oldSize: 10,
      consistencyProof: fork.consistencyProof(10, 20),
      checkpointNote: fork.signedCheckpoint(LOG_SECRET, 20),
    });
    expect(witness.handleAddCheckpoint(forked, 1_800_000_000).status).toBe(422);
    expect(witness.latest?.treeSize).toBe(10);

    // Honest growth → 200.
    const growth = encodeAddCheckpointRequest({
      oldSize: 10,
      consistencyProof: log.consistencyProof(10, 20),
      checkpointNote: log.signedCheckpoint(LOG_SECRET, 20),
    });
    expect(witness.handleAddCheckpoint(growth, 1_800_000_000).status).toBe(200);
    expect(witness.latest?.treeSize).toBe(20);

    // Same size, different root → 422. Bad log signature → 403.
    // Unknown origin → 404. Old size above checkpoint → 400.
    const sameSizeFork = new TransparencyLog(ORIGIN);
    for (let i = 1; i <= 20; i++) sameSizeFork.append(schemaEntry(300 + i));
    expect(
      witness.handleAddCheckpoint(
        encodeAddCheckpointRequest({
          oldSize: 20,
          consistencyProof: [],
          checkpointNote: sameSizeFork.signedCheckpoint(LOG_SECRET, 20),
        }),
        1_800_000_000,
      ).status,
    ).toBe(422);
    expect(
      witness.handleAddCheckpoint(
        encodeAddCheckpointRequest({
          oldSize: 20,
          consistencyProof: [],
          checkpointNote: signCheckpoint(log.checkpoint(20), ATTACKER_SECRET),
        }),
        1_800_000_000,
      ).status,
    ).toBe(403);
    const otherLog = new TransparencyLog("other.example/log");
    otherLog.append(schemaEntry(1));
    expect(
      witness.handleAddCheckpoint(
        encodeAddCheckpointRequest({
          oldSize: 20,
          consistencyProof: [],
          checkpointNote: otherLog.signedCheckpoint(LOG_SECRET, 1),
        }),
        1_800_000_000,
      ).status,
    ).toBe(404);
    expect(
      witness.handleAddCheckpoint(
        encodeAddCheckpointRequest({
          oldSize: 99,
          consistencyProof: [],
          checkpointNote: log.signedCheckpoint(LOG_SECRET, 20),
        }),
        1_800_000_000,
      ).status,
    ).toBe(400);
    expect(witness.latest?.treeSize).toBe(20);
  });

  it("restore refuses rollback of persisted witness state", () => {
    const log = filledLog(10);
    const witness = makeWitness();
    witness.restore({ origin: ORIGIN, treeSize: 10, rootHash: log.rootHash(10) });
    expect(() =>
      witness.restore({ origin: ORIGIN, treeSize: 5, rootHash: log.rootHash(5) }),
    ).toThrow(/roll back/);
    expect(formatSignatureLine(cosignCheckpoint(log.checkpoint(), "w.example/w", WITNESS2_SECRET, 1))).toMatch(
      /^— w\.example\/w /,
    );
  });
});
