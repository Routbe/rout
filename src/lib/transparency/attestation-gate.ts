/**
 * Runtime attestation gate: a Swiss node refuses to start a binary or
 * container unless BOTH of these hold, verified live at start time:
 *
 *   1. a valid Cosign signature over the exact image digest (keyless
 *      identity + OIDC issuer pinned exactly in policy, or a pinned
 *      public key), checked by the real `cosign` binary; and
 *   2. a live C2SP tlog checkpoint (log signature + witness quorum with
 *      freshness, witnesses outside Infomaniak) that is consistent with
 *      the node's persisted trusted checkpoint (anti-split-view) and
 *      carries a Merkle inclusion proof for the release-digest entry
 *      naming this exact digest and commit.
 *
 * Every failure throws. There is no partial-trust return value, no
 * "warn and continue", and no fallback when the log, the witnesses, or
 * the cosign binary are unreachable: unreachable means refused.
 *
 * This module is sans-I/O except for the injected fetcher and cosign
 * runner, so the decision logic is unit-testable with the same
 * TEST-ONLY key fixtures as tlog.test.ts. scripts/attestation-gate.ts
 * is the thin CLI the systemd unit runs as ExecStartPre.
 */
import {
  CheckpointVerifier,
  TlogError,
  base64Decode,
  base64Encode,
  bytesEqual,
  decodeAnchorEntry,
  decodeEntryBundle,
  encodeAnchorEntry,
  entryBundlePath,
  leafHash,
  parseVerifierKey,
  validateAnchorEntry,
  verifyInclusionProof,
  type AnchorEntry,
  type CheckpointPolicy,
  type TrustedCheckpoint,
} from "./tlog";

export class AttestationError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "AttestationError";
    this.code = code;
  }
}

function fail(code: string, message: string): never {
  throw new AttestationError(code, message);
}

/** The release being gated. Digest and commit must match the tlog entry. */
export interface ReleaseManifest {
  /** Semver of the release, as recorded in the release-digest entry. */
  version: string;
  /** Image reference without digest, e.g. "rout-app" or a registry path. */
  image: string;
  /** "sha256:<64 hex>" image manifest digest. Tags are never accepted. */
  digest: string;
  /** Full 40-hex commit the image was built from. */
  commit: string;
  /** Leaf index of the release-digest entry in the transparency log. */
  leafIndex: number;
}

export interface CosignPolicy {
  /** Path to the hash-pinned cosign binary on the node. */
  binary: string;
  /**
   * Keyless mode: exact certificate identity (no regex, no wildcard)
   * and exact OIDC issuer. Both must be set together.
   */
  certificateIdentity?: string;
  certificateOidcIssuer?: string;
  /** Key mode: path to a pinned cosign public key file. */
  publicKeyPath?: string;
}

export interface AttestationPolicy {
  /** Checkpoint origin, e.g. "rout.be/log". */
  origin: string;
  /** Signed-note verifier key (vkey) of the log. */
  logVkey: string;
  /** Vkeys of witnesses outside Infomaniak. At least `quorum` required. */
  witnessVkeys: string[];
  /** Distinct witness cosignatures required; must be at least 1. */
  quorum: number;
  /** Cosignatures older than this do not count (live-ness bound). */
  maxCosignatureAgeSeconds: number;
  /** HTTPS base URL of the log serving layer, e.g. "https://rout.be/log". */
  tlogBaseUrl: string;
  cosign: CosignPolicy;
}

const DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
const COMMIT_PATTERN = /^[0-9a-f]{40}$/;
// Image reference: lowercase registry/repository path, no tag, no digest.
const IMAGE_PATTERN =
  /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)+$|^[a-z0-9]+(?:[._-][a-z0-9]+)*$/;

export function validateManifest(manifest: unknown): ReleaseManifest {
  if (typeof manifest !== "object" || manifest === null || Array.isArray(manifest)) {
    fail("bad-manifest", "release manifest must be an object");
  }
  const record = manifest as Record<string, unknown>;
  const allowed = ["version", "image", "digest", "commit", "leafIndex"];
  const keys = Object.keys(record);
  if (keys.length !== allowed.length || !allowed.every((k) => keys.includes(k))) {
    fail("bad-manifest", `manifest fields must be exactly: ${allowed.join(", ")}`);
  }
  const { version, image, digest, commit, leafIndex } = record;
  if (typeof image !== "string" || !IMAGE_PATTERN.test(image) || image.includes("@")) {
    fail("bad-manifest", "image must be a bare repository path (no tag, no digest)");
  }
  if (typeof digest !== "string" || !DIGEST_PATTERN.test(digest)) {
    fail("bad-manifest", "digest must be sha256:<64 lowercase hex>");
  }
  if (typeof commit !== "string" || !COMMIT_PATTERN.test(commit)) {
    fail("bad-manifest", "commit must be a full 40-hex commit id");
  }
  if (!Number.isSafeInteger(leafIndex) || (leafIndex as number) < 0) {
    fail("bad-manifest", "leafIndex must be a non-negative integer");
  }
  // Reuse the tlog allowlist validation for version/digest/commit shape.
  validateAnchorEntry({ type: "release-digest", version, digest, commit });
  return {
    version: version as string,
    image,
    digest,
    commit,
    leafIndex: leafIndex as number,
  };
}

export function validatePolicy(policy: unknown): AttestationPolicy {
  if (typeof policy !== "object" || policy === null || Array.isArray(policy)) {
    fail("bad-policy", "attestation policy must be an object");
  }
  const p = policy as AttestationPolicy;
  if (typeof p.origin !== "string" || p.origin.length === 0) {
    fail("bad-policy", "origin is required");
  }
  // Parse vkeys now so a malformed policy fails before any network use.
  parseVerifierKey(p.logVkey);
  if (!Array.isArray(p.witnessVkeys) || p.witnessVkeys.length === 0) {
    fail("bad-policy", "at least one witness vkey is required");
  }
  for (const vkey of p.witnessVkeys) parseVerifierKey(vkey);
  if (!Number.isSafeInteger(p.quorum) || p.quorum < 1) {
    fail("bad-policy", "quorum must be at least 1 (0 is never a downgrade)");
  }
  if (p.quorum > p.witnessVkeys.length) {
    fail("bad-policy", "quorum exceeds configured witnesses");
  }
  if (
    !Number.isSafeInteger(p.maxCosignatureAgeSeconds) ||
    p.maxCosignatureAgeSeconds < 60 ||
    p.maxCosignatureAgeSeconds > 7 * 24 * 3600
  ) {
    fail("bad-policy", "maxCosignatureAgeSeconds must be between 60 and 604800");
  }
  let url: URL;
  try {
    url = new URL(p.tlogBaseUrl);
  } catch {
    fail("bad-policy", "tlogBaseUrl is not a URL");
  }
  if (url.protocol !== "https:") {
    fail("bad-policy", "tlogBaseUrl must be https (live checkpoint over TLS)");
  }
  if (url.username || url.password || url.search || url.hash) {
    fail("bad-policy", "tlogBaseUrl must not carry credentials, query or fragment");
  }
  const cosign = p.cosign;
  if (!cosign || typeof cosign.binary !== "string" || !cosign.binary.startsWith("/")) {
    fail("bad-policy", "cosign.binary must be an absolute path");
  }
  const keyless =
    cosign.certificateIdentity !== undefined || cosign.certificateOidcIssuer !== undefined;
  const keyed = cosign.publicKeyPath !== undefined;
  if (keyless === keyed) {
    fail("bad-policy", "exactly one cosign mode: keyless identity or public key");
  }
  if (keyless) {
    if (!cosign.certificateIdentity || !cosign.certificateOidcIssuer) {
      fail("bad-policy", "keyless mode needs identity AND issuer");
    }
    if (/[*?[\]{}()|+^$\\]/.test(cosign.certificateIdentity)) {
      fail("bad-policy", "certificate identity must be exact, not a pattern");
    }
    if (!cosign.certificateOidcIssuer.startsWith("https://")) {
      fail("bad-policy", "certificate OIDC issuer must be an https URL");
    }
  }
  if (keyed && !cosign.publicKeyPath!.startsWith("/")) {
    fail("bad-policy", "cosign.publicKeyPath must be an absolute path");
  }
  return p;
}

function checkpointPolicy(policy: AttestationPolicy, nowSeconds: number): CheckpointPolicy {
  return {
    origin: policy.origin,
    logKey: parseVerifierKey(policy.logVkey),
    witnesses: policy.witnessVkeys.map(parseVerifierKey),
    quorum: policy.quorum,
    maxAgeSeconds: policy.maxCosignatureAgeSeconds,
    nowSeconds,
  };
}

/** Exact cosign argv. Digest-pinned reference only; never a tag. */
export function cosignVerifyArgs(
  manifest: ReleaseManifest,
  policy: AttestationPolicy,
): string[] {
  const reference = `${manifest.image}@${manifest.digest}`;
  if (policy.cosign.publicKeyPath) {
    return ["verify", "--key", policy.cosign.publicKeyPath, reference];
  }
  return [
    "verify",
    "--certificate-identity",
    policy.cosign.certificateIdentity!,
    "--certificate-oidc-issuer",
    policy.cosign.certificateOidcIssuer!,
    reference,
  ];
}

/** Runs cosign; resolves only on exit 0. Any other outcome must throw. */
export type CosignRunner = (binary: string, args: string[]) => Promise<void>;

/** Fetches one log resource as bytes. Must throw on non-200/timeout. */
export type TlogFetcher = (url: string) => Promise<Uint8Array>;

export interface InclusionEvidence {
  /** Live signed checkpoint note (log signature + witness cosignatures). */
  checkpointNote: string;
  /** Base64 Merkle inclusion proof hashes for the manifest leaf. */
  inclusionProof: string[];
  /** Base64 consistency proof from the trusted checkpoint, if growing. */
  consistencyProof?: string[];
  /**
   * Raw entry bytes served by the log at the manifest leaf index
   * (from the entry bundle). Must decode to exactly this release.
   */
  servedEntry: Uint8Array;
}

export interface AttestationVerdict {
  digest: string;
  commit: string;
  leafIndex: number;
  treeSize: number;
  rootHash: string; // base64
  witnesses: string[];
  /** Trusted checkpoint to persist atomically after a pass. */
  nextTrusted: { origin: string; treeSize: number; rootHash: string };
}

function decodeProof(proof: string[], what: string): Uint8Array[] {
  if (!Array.isArray(proof) || proof.length > 63) {
    fail("bad-proof", `${what} proof must be an array of at most 63 hashes`);
  }
  return proof.map((hash) => {
    const bytes = base64Decode(hash);
    if (bytes.length !== 32) fail("bad-proof", `${what} proof hash is not 32 bytes`);
    return bytes;
  });
}

/**
 * The pure decision: cosign result is supplied by the caller having run
 * the runner (see verifyAttestation), everything tlog is checked here.
 * Throws AttestationError/TlogError on any failure.
 */
export function verifyTlogEvidence(args: {
  manifest: ReleaseManifest;
  policy: AttestationPolicy;
  evidence: InclusionEvidence;
  trusted: TrustedCheckpoint | null;
  allowFirstCheckpoint?: boolean;
  nowSeconds: number;
}): AttestationVerdict {
  const { manifest, policy, evidence, nowSeconds } = args;
  // 1. The entry the log serves at this index must be exactly this
  //    release. A different digest/commit/version refuses the start,
  //    even if its inclusion proof is valid for that other entry.
  let served: AnchorEntry;
  try {
    served = decodeAnchorEntry(evidence.servedEntry);
  } catch (error) {
    fail("bad-entry", `served entry does not decode: ${(error as Error).message}`);
  }
  if (
    served!.type !== "release-digest" ||
    served!.version !== manifest.version ||
    served!.digest !== manifest.digest ||
    served!.commit !== manifest.commit
  ) {
    fail("entry-mismatch", "tlog entry does not name this exact release digest/commit");
  }
  const expectedEntry = encodeAnchorEntry({
    type: "release-digest",
    version: manifest.version,
    digest: manifest.digest,
    commit: manifest.commit,
  });
  if (!bytesEqual(expectedEntry, evidence.servedEntry)) {
    fail("entry-mismatch", "served entry bytes are not the canonical release entry");
  }

  // 2. Live checkpoint: origin, log signature, witness quorum and
  //    freshness, plus anti-split-view against the persisted trusted
  //    checkpoint (rollback / same-size fork / inconsistent growth all
  //    refuse, without mutating state).
  const verifier = new CheckpointVerifier(args.trusted);
  let verified;
  try {
    verified = verifier.accept(evidence.checkpointNote, checkpointPolicy(policy, nowSeconds), {
      consistencyProof: evidence.consistencyProof
        ? decodeProof(evidence.consistencyProof, "consistency")
        : undefined,
      allowFirstCheckpoint: args.allowFirstCheckpoint === true,
    });
  } catch (error) {
    if (error instanceof TlogError) {
      fail(`checkpoint-${error.code}`, error.message);
    }
    throw error;
  }
  const { checkpoint } = verified!;

  // 3. Merkle inclusion of this leaf under the cosigned root.
  if (manifest.leafIndex >= checkpoint.treeSize) {
    fail("not-included", "leaf index is beyond the cosigned tree size");
  }
  const included = verifyInclusionProof({
    leafHash: leafHash(evidence.servedEntry),
    index: manifest.leafIndex,
    treeSize: checkpoint.treeSize,
    proof: decodeProof(evidence.inclusionProof, "inclusion"),
    rootHash: checkpoint.rootHash,
  });
  if (!included) {
    fail("not-included", "Merkle inclusion proof does not verify under cosigned root");
  }

  return {
    digest: manifest.digest,
    commit: manifest.commit,
    leafIndex: manifest.leafIndex,
    treeSize: checkpoint.treeSize,
    rootHash: base64Encode(checkpoint.rootHash),
    witnesses: verified!.cosignatures.map((c) => c.name),
    nextTrusted: {
      origin: checkpoint.origin,
      treeSize: checkpoint.treeSize,
      rootHash: base64Encode(checkpoint.rootHash),
    },
  };
}

function joinUrl(base: string, path: string): string {
  return `${base.replace(/\/+$/, "")}/${path.replace(/^\/+/, "")}`;
}

async function fetchJson(fetcher: TlogFetcher, url: string): Promise<unknown> {
  const bytes = await fetcher(url);
  try {
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    fail("bad-response", `log response from ${url} is not JSON`);
  }
}

/**
 * Fetch the live evidence from the log serving layer:
 *   GET <base>/checkpoint                       signed note (text)
 *   GET <base>/proof/inclusion?index=&size=     {proof: [base64]}
 *   GET <base>/proof/consistency?from=&to=      {proof: [base64]}
 *   GET <base>/tile/entries/<bundle>[.p/<w>]    entry bundle (C2SP tiles)
 * The serving layer cannot forge any of this: checkpoint signatures,
 * quorum, consistency and inclusion are all verified locally. It can
 * only withhold, which refuses the start (fail-closed).
 */
export async function fetchEvidence(args: {
  manifest: ReleaseManifest;
  policy: AttestationPolicy;
  trusted: TrustedCheckpoint | null;
  fetcher: TlogFetcher;
}): Promise<InclusionEvidence> {
  const { manifest, policy, fetcher } = args;
  const base = policy.tlogBaseUrl;
  const checkpointBytes = await fetcher(joinUrl(base, "checkpoint"));
  const checkpointNote = new TextDecoder().decode(checkpointBytes);

  // Tree size is read from the (still unverified) note only to size the
  // proof requests; verifyTlogEvidence re-checks everything signed.
  const sizeLine = checkpointNote.split("\n")[1] ?? "";
  if (!/^(0|[1-9][0-9]*)$/.test(sizeLine)) {
    fail("bad-checkpoint", "live checkpoint has no canonical tree size");
  }
  const treeSize = Number(sizeLine);

  const inclusion = (await fetchJson(
    fetcher,
    joinUrl(base, `proof/inclusion?index=${manifest.leafIndex}&size=${treeSize}`),
  )) as { proof?: unknown };
  if (!Array.isArray(inclusion.proof)) fail("bad-response", "inclusion proof missing");

  let consistencyProof: string[] | undefined;
  if (args.trusted && treeSize > args.trusted.treeSize) {
    const consistency = (await fetchJson(
      fetcher,
      joinUrl(base, `proof/consistency?from=${args.trusted.treeSize}&to=${treeSize}`),
    )) as { proof?: unknown };
    if (!Array.isArray(consistency.proof)) fail("bad-response", "consistency proof missing");
    consistencyProof = consistency.proof as string[];
  }

  const bundleIndex = Math.floor(manifest.leafIndex / 256);
  // Rightmost bundle may be partial (.p/<width>) at the tree tip.
  const bundleWidth = Math.min(256, treeSize - bundleIndex * 256);
  if (bundleWidth < 1) fail("bad-entry", "leaf index beyond live tree size");
  const bundleBytes = await fetcher(
    joinUrl(base, entryBundlePath(bundleIndex, bundleWidth)),
  );
  const entries = decodeEntryBundle(bundleBytes, bundleWidth);
  const servedEntry = entries[manifest.leafIndex % 256];
  if (!servedEntry) fail("bad-entry", "entry bundle does not contain the manifest leaf");

  return {
    checkpointNote,
    inclusionProof: inclusion.proof as string[],
    consistencyProof,
    servedEntry,
  };
}

/**
 * Full gate: Cosign signature AND live tlog inclusion, in that order,
 * both mandatory. The caller persists verdict.nextTrusted atomically
 * only after this resolves.
 */
export async function verifyAttestation(args: {
  manifest: ReleaseManifest;
  policy: AttestationPolicy;
  trusted: TrustedCheckpoint | null;
  allowFirstCheckpoint?: boolean;
  nowSeconds: number;
  fetcher: TlogFetcher;
  cosignRunner: CosignRunner;
}): Promise<AttestationVerdict> {
  const manifest = validateManifest(args.manifest);
  const policy = validatePolicy(args.policy);
  try {
    await args.cosignRunner(policy.cosign.binary, cosignVerifyArgs(manifest, policy));
  } catch (error) {
    fail(
      "cosign-refused",
      `cosign verification failed for ${manifest.image}@${manifest.digest}: ${(error as Error).message}`,
    );
  }
  const evidence = await fetchEvidence({
    manifest,
    policy,
    trusted: args.trusted,
    fetcher: args.fetcher,
  });
  return verifyTlogEvidence({
    manifest,
    policy,
    evidence,
    trusted: args.trusted,
    allowFirstCheckpoint: args.allowFirstCheckpoint,
    nowSeconds: args.nowSeconds,
  });
}
