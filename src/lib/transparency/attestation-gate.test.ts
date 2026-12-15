// @vitest-environment node
import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  SIGNATURE_TYPE_COSIGNATURE,
  SIGNATURE_TYPE_LOG,
  TransparencyLog,
  appendSignatureLine,
  base64Encode,
  cosignCheckpoint,
  encodeAddCheckpointRequest,
  encodeVerifierKey,
  makeVerifierKey,
  utf8,
  type AnchorEntry,
} from "./tlog";
import {
  cosignVerifyArgs,
  validateManifest,
  validatePolicy,
  verifyAttestation,
  verifyTlogEvidence,
  type AttestationPolicy,
  type InclusionEvidence,
  type ReleaseManifest,
} from "./attestation-gate";
import {
  WitnessService,
  decodeWitnessState,
  encodeWitnessState,
  type WitnessStateStore,
} from "./witness-service";

/**
 * TEST-ONLY key fixtures, derived from public strings exactly like
 * tlog.test.ts. Known to every reader; never production material.
 */
function testKey(label: string): Uint8Array {
  return sha256(utf8(`rout ceiling7 TEST ONLY key fixture: ${label}`));
}

const ORIGIN = "rout.be/log";
const LOG_SECRET = testKey("log");
const WITNESS1_SECRET = testKey("witness-1");
const WITNESS2_SECRET = testKey("witness-2");
const ATTACKER_SECRET = testKey("attacker");
const NOW = 1_800_000_000;
const DIGEST = `sha256:${"a".repeat(64)}`;
const COMMIT = "b".repeat(40);

function vkey(name: string, type: number, secret: Uint8Array): string {
  return encodeVerifierKey(makeVerifierKey(name, type, ed25519.getPublicKey(secret)));
}

function policy(overrides: Partial<AttestationPolicy> = {}): AttestationPolicy {
  return {
    origin: ORIGIN,
    logVkey: vkey(ORIGIN, SIGNATURE_TYPE_LOG, LOG_SECRET),
    witnessVkeys: [
      vkey("witness1.example/rout", SIGNATURE_TYPE_COSIGNATURE, WITNESS1_SECRET),
      vkey("witness2.example/rout", SIGNATURE_TYPE_COSIGNATURE, WITNESS2_SECRET),
    ],
    quorum: 2,
    maxCosignatureAgeSeconds: 3600,
    tlogBaseUrl: "https://rout.be/log",
    cosign: {
      binary: "/usr/local/bin/cosign",
      certificateIdentity:
        "https://github.com/Routbe/rout/.github/workflows/assurance.yml@refs/heads/main",
      certificateOidcIssuer: "https://token.actions.githubusercontent.com",
    },
    ...overrides,
  };
}

function manifest(overrides: Partial<ReleaseManifest> = {}): ReleaseManifest {
  return {
    version: "1.2.3",
    image: "rout-app",
    digest: DIGEST,
    commit: COMMIT,
    leafIndex: 1,
    ...overrides,
  };
}

function releaseEntry(overrides: Partial<Extract<AnchorEntry, { type: "release-digest" }>> = {}): AnchorEntry {
  return { type: "release-digest", version: "1.2.3", digest: DIGEST, commit: COMMIT, ...overrides };
}

/** Log with the release at leaf 1, checkpoint cosigned by both witnesses. */
function fixture(options: { cosignAt?: number; witnesses?: Uint8Array[] } = {}) {
  const log = new TransparencyLog(ORIGIN);
  log.append({ type: "schema-chain-hash", schemaVersion: 330, chainHash: DIGEST, previousChainHash: DIGEST });
  const leafIndex = log.append(releaseEntry());
  log.append(releaseEntry({ version: "1.2.4", digest: `sha256:${"c".repeat(64)}` }));
  let note = log.signedCheckpoint(LOG_SECRET);
  const names = ["witness1.example/rout", "witness2.example/rout"];
  (options.witnesses ?? [WITNESS1_SECRET, WITNESS2_SECRET]).forEach((secret, i) => {
    note = appendSignatureLine(
      note,
      cosignCheckpoint(log.checkpoint(), names[i]!, secret, options.cosignAt ?? NOW - 60),
    );
  });
  const evidence: InclusionEvidence = {
    checkpointNote: note,
    inclusionProof: log.inclusionProof(leafIndex).map(base64Encode),
    servedEntry: log.encodedEntry(leafIndex),
  };
  return { log, leafIndex, evidence };
}

describe("attestation gate: tlog evidence", () => {
  it("accepts a cosigned checkpoint with a valid inclusion proof", () => {
    const { evidence } = fixture();
    const verdict = verifyTlogEvidence({
      manifest: manifest(),
      policy: policy(),
      evidence,
      trusted: null,
      allowFirstCheckpoint: true,
      nowSeconds: NOW,
    });
    expect(verdict.digest).toBe(DIGEST);
    expect(verdict.treeSize).toBe(3);
    expect(verdict.witnesses).toHaveLength(2);
    expect(verdict.nextTrusted.treeSize).toBe(3);
  });

  it("refuses the first checkpoint without explicit provisioning flag", () => {
    const { evidence } = fixture();
    expect(() =>
      verifyTlogEvidence({
        manifest: manifest(),
        policy: policy(),
        evidence,
        trusted: null,
        nowSeconds: NOW,
      }),
    ).toThrow(/allowFirstCheckpoint/);
  });

  it("refuses when the served entry names a different digest", () => {
    const { log, evidence } = fixture();
    const other = log.encodedEntry(2);
    expect(() =>
      verifyTlogEvidence({
        manifest: manifest(),
        policy: policy(),
        evidence: { ...evidence, servedEntry: other },
        trusted: null,
        allowFirstCheckpoint: true,
        nowSeconds: NOW,
      }),
    ).toThrow(/does not name this exact release/);
  });

  it("refuses a tampered inclusion proof", () => {
    const { evidence } = fixture();
    const proof = [...evidence.inclusionProof];
    proof[0] = base64Encode(sha256(utf8("forged")));
    expect(() =>
      verifyTlogEvidence({
        manifest: manifest(),
        policy: policy(),
        evidence: { ...evidence, inclusionProof: proof },
        trusted: null,
        allowFirstCheckpoint: true,
        nowSeconds: NOW,
      }),
    ).toThrow(/inclusion proof does not verify/);
  });

  it("refuses below-quorum and stale cosignatures", () => {
    const one = fixture({ witnesses: [WITNESS1_SECRET] });
    expect(() =>
      verifyTlogEvidence({
        manifest: manifest(),
        policy: policy(),
        evidence: one.evidence,
        trusted: null,
        allowFirstCheckpoint: true,
        nowSeconds: NOW,
      }),
    ).toThrow(/quorum/);

    const stale = fixture({ cosignAt: NOW - 7200 });
    expect(() =>
      verifyTlogEvidence({
        manifest: manifest(),
        policy: policy(),
        evidence: stale.evidence,
        trusted: null,
        allowFirstCheckpoint: true,
        nowSeconds: NOW,
      }),
    ).toThrow(/quorum/);
  });

  it("refuses an attacker-cosigned checkpoint (unknown witness keys)", () => {
    const forged = fixture({ witnesses: [ATTACKER_SECRET, ATTACKER_SECRET] });
    expect(() =>
      verifyTlogEvidence({
        manifest: manifest(),
        policy: policy(),
        evidence: forged.evidence,
        trusted: null,
        allowFirstCheckpoint: true,
        nowSeconds: NOW,
      }),
    ).toThrow(/quorum/);
  });

  it("refuses split-view: same-size fork and rollback vs trusted state", () => {
    const { log, evidence } = fixture();
    const trusted = { origin: ORIGIN, treeSize: 3, rootHash: log.rootHash() };

    // Fork: same size, different history, validly signed+cosigned.
    const fork = new TransparencyLog(ORIGIN);
    fork.append(releaseEntry({ version: "9.9.9" }));
    fork.append(releaseEntry());
    fork.append(releaseEntry({ version: "9.9.10" }));
    let forkNote = fork.signedCheckpoint(LOG_SECRET);
    forkNote = appendSignatureLine(
      forkNote,
      cosignCheckpoint(fork.checkpoint(), "witness1.example/rout", WITNESS1_SECRET, NOW - 60),
    );
    forkNote = appendSignatureLine(
      forkNote,
      cosignCheckpoint(fork.checkpoint(), "witness2.example/rout", WITNESS2_SECRET, NOW - 60),
    );
    expect(() =>
      verifyTlogEvidence({
        manifest: manifest(),
        policy: policy(),
        evidence: {
          checkpointNote: forkNote,
          inclusionProof: fork.inclusionProof(1).map(base64Encode),
          servedEntry: fork.encodedEntry(1),
        },
        trusted,
        nowSeconds: NOW,
      }),
    ).toThrow(/different root|split/);

    // Rollback: smaller tree than trusted.
    expect(() =>
      verifyTlogEvidence({
        manifest: manifest(),
        policy: policy(),
        evidence,
        trusted: { ...trusted, treeSize: 4 },
        nowSeconds: NOW,
      }),
    ).toThrow(/rolled back/);
  });

  it("accepts growth only with a consistency proof", () => {
    const { log, evidence } = fixture();
    const trusted = { origin: ORIGIN, treeSize: 2, rootHash: log.rootHash(2) };
    expect(() =>
      verifyTlogEvidence({
        manifest: manifest(),
        policy: policy(),
        evidence,
        trusted,
        nowSeconds: NOW,
      }),
    ).toThrow(/consistency proof/);
    const verdict = verifyTlogEvidence({
      manifest: manifest(),
      policy: policy(),
      evidence: {
        ...evidence,
        consistencyProof: log.consistencyProof(2, 3).map(base64Encode),
      },
      trusted,
      nowSeconds: NOW,
    });
    expect(verdict.treeSize).toBe(3);
  });
});

describe("attestation gate: manifest and policy validation", () => {
  it("rejects tags, short digests and extra manifest fields", () => {
    expect(() => validateManifest(manifest({ image: "rout-app:latest" }))).toThrow();
    expect(() => validateManifest(manifest({ digest: "sha256:abc" }))).toThrow();
    expect(() => validateManifest({ ...manifest(), note: "x" })).toThrow(/exactly/);
    expect(() => validateManifest(manifest({ commit: "abc" }))).toThrow();
  });

  it("rejects quorum 0, http log URL and pattern cosign identity", () => {
    expect(() => validatePolicy(policy({ quorum: 0 }))).toThrow(/quorum/);
    expect(() => validatePolicy(policy({ tlogBaseUrl: "http://rout.be/log" }))).toThrow(/https/);
    expect(() =>
      validatePolicy(
        policy({
          cosign: {
            binary: "/usr/local/bin/cosign",
            certificateIdentity: "https://github.com/Routbe/.*",
            certificateOidcIssuer: "https://token.actions.githubusercontent.com",
          },
        }),
      ),
    ).toThrow(/exact/);
  });

  it("builds exact digest-pinned cosign argv", () => {
    expect(cosignVerifyArgs(manifest(), policy())).toEqual([
      "verify",
      "--certificate-identity",
      "https://github.com/Routbe/rout/.github/workflows/assurance.yml@refs/heads/main",
      "--certificate-oidc-issuer",
      "https://token.actions.githubusercontent.com",
      `rout-app@${DIGEST}`,
    ]);
  });
});

describe("attestation gate: full verify (cosign AND tlog)", () => {
  function liveFetcher(log: TransparencyLog, note: string) {
    return async (url: string): Promise<Uint8Array> => {
      if (url.endsWith("/checkpoint")) return utf8(note);
      if (url.includes("/proof/inclusion")) {
        return utf8(JSON.stringify({ proof: log.inclusionProof(1).map(base64Encode) }));
      }
      if (url.includes("/tile/entries/")) return log.entryBundle(0);
      throw new Error(`unexpected fetch ${url}`);
    };
  }

  it("passes only when cosign and live tlog both pass", async () => {
    const { log, evidence } = fixture();
    const verdict = await verifyAttestation({
      manifest: manifest(),
      policy: policy(),
      trusted: null,
      allowFirstCheckpoint: true,
      nowSeconds: NOW,
      fetcher: liveFetcher(log, evidence.checkpointNote),
      cosignRunner: async () => {},
    });
    expect(verdict.witnesses).toHaveLength(2);
  });

  it("refuses when cosign fails, even with perfect tlog evidence", async () => {
    const { log, evidence } = fixture();
    await expect(
      verifyAttestation({
        manifest: manifest(),
        policy: policy(),
        trusted: null,
        allowFirstCheckpoint: true,
        nowSeconds: NOW,
        fetcher: liveFetcher(log, evidence.checkpointNote),
        cosignRunner: async () => {
          throw new Error("no matching signatures");
        },
      }),
    ).rejects.toThrow(/cosign verification failed/);
  });

  it("refuses when the log is unreachable (withholding = refused)", async () => {
    await expect(
      verifyAttestation({
        manifest: manifest(),
        policy: policy(),
        trusted: null,
        allowFirstCheckpoint: true,
        nowSeconds: NOW,
        fetcher: async () => {
          throw new Error("connection refused");
        },
        cosignRunner: async () => {},
      }),
    ).rejects.toThrow(/connection refused/);
  });
});

describe("external witness service", () => {
  function memoryStore(): WitnessStateStore & { state: ReturnType<typeof decodeWitnessState> | null; failNext: boolean } {
    const store = {
      state: null as ReturnType<typeof decodeWitnessState> | null,
      failNext: false,
      load() {
        return store.state;
      },
      store(latest: Parameters<WitnessStateStore["store"]>[0]) {
        if (store.failNext) throw new Error("disk full");
        store.state = decodeWitnessState(encodeWitnessState(latest));
      },
    };
    return store;
  }

  function service(store: WitnessStateStore) {
    return new WitnessService({
      name: "witness1.example/rout",
      secretKey: WITNESS1_SECRET,
      logVkey: vkey(ORIGIN, SIGNATURE_TYPE_LOG, LOG_SECRET),
      store,
      nowSeconds: () => NOW,
    });
  }

  it("cosigns a consistent checkpoint and persists before responding", () => {
    const store = memoryStore();
    const witness = service(store);
    const log = new TransparencyLog(ORIGIN);
    log.append(releaseEntry());
    const body = encodeAddCheckpointRequest({
      oldSize: 0,
      consistencyProof: [],
      checkpointNote: log.signedCheckpoint(LOG_SECRET),
    });
    const result = witness.addCheckpoint(body);
    expect(result.status).toBe(200);
    expect(store.state?.treeSize).toBe(1);

    // Restart restores state; a fork at the same size is refused (422).
    const restarted = service(store);
    const fork = new TransparencyLog(ORIGIN);
    fork.append(releaseEntry({ version: "9.9.9" }));
    const forkBody = encodeAddCheckpointRequest({
      oldSize: 1,
      consistencyProof: [],
      checkpointNote: fork.signedCheckpoint(LOG_SECRET),
    });
    expect(restarted.addCheckpoint(forkBody).status).toBe(422);
  });

  it("withholds the cosignature when persistence fails and poisons itself", () => {
    const store = memoryStore();
    store.failNext = true;
    const witness = service(store);
    const log = new TransparencyLog(ORIGIN);
    log.append(releaseEntry());
    const body = encodeAddCheckpointRequest({
      oldSize: 0,
      consistencyProof: [],
      checkpointNote: log.signedCheckpoint(LOG_SECRET),
    });
    const result = witness.addCheckpoint(body);
    expect(result.status).toBe(500);
    expect(store.state).toBeNull();
    expect(witness.poisoned).toBe(true);
    expect(witness.addCheckpoint(body).status).toBe(500);
  });

  it("refuses unknown origins and bad log signatures", () => {
    const witness = service(memoryStore());
    const other = new TransparencyLog("other.example/log");
    other.append(releaseEntry());
    const body = encodeAddCheckpointRequest({
      oldSize: 0,
      consistencyProof: [],
      checkpointNote: other.signedCheckpoint(LOG_SECRET),
    });
    expect(witness.addCheckpoint(body).status).toBe(404);

    const log = new TransparencyLog(ORIGIN);
    log.append(releaseEntry());
    const badSig = encodeAddCheckpointRequest({
      oldSize: 0,
      consistencyProof: [],
      checkpointNote: log.signedCheckpoint(ATTACKER_SECRET),
    });
    expect(witness.addCheckpoint(badSig).status).toBe(403);
  });
});
