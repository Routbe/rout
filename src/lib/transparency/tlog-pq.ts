/**
 * Post-quantum checkpoint cosignatures for the C2SP transparency log.
 *
 * Two layers, kept distinct on purpose:
 *
 * 1. Standard C2SP ML-DSA-44 checkpoint cosignatures (signed-note type 0x06,
 *    c2sp.org/tlog-cosignature@v1.1.0): timestamp || ML-DSA-44 signature over
 *    the binary `CosignedSubtree` struct (label "subtree/v1\n\0", cosigner
 *    name, timestamp, origin, start=0, end=treeSize, root hash). This is the
 *    interoperable form other witnesses/monitors understand. Extension lines
 *    are not covered by it, so this profile refuses checkpoints that carry
 *    any.
 *
 * 2. ROUT hybrid profile: Ed25519 log signature (type 0x01) AND an
 *    ML-DSA-65 checkpoint cosignature, both required. C2SP assigns no
 *    signature-type byte to ML-DSA-65, so the ROUT cosignature uses the
 *    signed-note escape hatch: type 0xff followed by the longer identifier
 *    "rout.tlog.ml-dsa-65-cosignature/v1" in the verifier-key material and
 *    key-ID derivation. Unknown-key verifiers ignore the line (signed-note
 *    semantics); ROUT verifiers in hybrid mode reject a checkpoint without
 *    a valid ML-DSA-65 cosignature — no silent downgrade to Ed25519-only.
 *    The signed message mirrors CosignedSubtree with a ROUT label so the
 *    ML-DSA-65 signature can never be replayed as a C2SP ML-DSA-44 one.
 *
 * The legacy Ed25519-only path remains `verifyCheckpoint` in tlog.ts and is
 * reachable only by naming it. Nothing here is wired to a route or key.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa44, ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  appendSignatureLine,
  base64Encode,
  bytesEqual,
  formatCheckpointBody,
  formatSignatureLine,
  parseSignedCheckpoint,
  signCheckpoint,
  toHex,
  utf8,
  validateCosignerName,
  verifyLogSignature,
  TlogError,
  type Checkpoint,
  type NoteSignature,
  type VerifierKey,
} from "./tlog";

export const SIGNATURE_TYPE_MLDSA44_COSIGNATURE = 0x06;
export const SIGNATURE_TYPE_ROUT_MLDSA65_COSIGNATURE = 0xff;
export const ROUT_MLDSA65_IDENTIFIER = "rout.tlog.ml-dsa-65-cosignature/v1";

export const ML_DSA44_PUBLIC_KEY_BYTES = 1312;
export const ML_DSA44_SIGNATURE_BYTES = 2420;
export const ML_DSA65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA65_SIGNATURE_BYTES = 3309;

function fail(code: string, message: string): never {
  throw new TlogError(code, message);
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
function u64(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0)
    fail("bad-value", "value must be a non-negative safe integer");
  const out = new Uint8Array(8);
  let rest = BigInt(value);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return out;
}
function readU64(bytes: Uint8Array): number {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) fail("bad-value", "64-bit value out of range");
  return Number(value);
}
/** TLS presentation-language opaque<1..255>: one length byte + bytes. */
function opaque(text: string): Uint8Array {
  const bytes = utf8(validateCosignerName(text));
  if (bytes.length > 255) fail("bad-name", "name exceeds 255 bytes");
  return concat([new Uint8Array([bytes.length]), bytes]);
}

function requireNoExtensions(checkpoint: Checkpoint): void {
  if (checkpoint.extensionLines.length > 0) {
    fail("bad-checkpoint", "post-quantum cosignatures do not cover extension lines; refusing");
  }
}
function requireTimestamp(timestamp: number): number {
  if (!Number.isSafeInteger(timestamp) || timestamp < 0)
    fail("bad-timestamp", "timestamp must be POSIX seconds");
  return timestamp;
}

/** C2SP CosignedSubtree bytes for a checkpoint cosignature (start = 0). */
export function cosignedSubtreeMessage(
  checkpoint: Checkpoint,
  cosignerName: string,
  timestamp: number,
): Uint8Array {
  requireNoExtensions(checkpoint);
  formatCheckpointBody(checkpoint); // canonical-form validation
  return concat([
    utf8("subtree/v1\n\0"),
    opaque(cosignerName),
    u64(requireTimestamp(timestamp)),
    opaque(checkpoint.origin),
    u64(0),
    u64(checkpoint.treeSize),
    checkpoint.rootHash,
  ]);
}

/** ROUT ML-DSA-65 cosignature message: same fields, ROUT domain label. */
export function routMldsa65CosignatureMessage(
  checkpoint: Checkpoint,
  cosignerName: string,
  timestamp: number,
): Uint8Array {
  requireNoExtensions(checkpoint);
  formatCheckpointBody(checkpoint);
  return concat([
    utf8("rout-tlog-ml-dsa-65-cosignature/v1\0"),
    opaque(cosignerName),
    u64(requireTimestamp(timestamp)),
    opaque(checkpoint.origin),
    u64(0),
    u64(checkpoint.treeSize),
    checkpoint.rootHash,
  ]);
}

// --- Verifier keys -----------------------------------------------------------

export interface PqVerifierKey {
  name: string;
  /** 0x06 (C2SP ML-DSA-44) or 0xff (ROUT ML-DSA-65, identifier follows). */
  signatureType: number;
  publicKey: Uint8Array;
  keyId: Uint8Array;
}

function pqKeyId(name: string, material: Uint8Array): Uint8Array {
  return sha256(concat([utf8(name), new Uint8Array([0x0a]), material])).slice(0, 4);
}
function mldsa44Material(publicKey: Uint8Array): Uint8Array {
  return concat([new Uint8Array([SIGNATURE_TYPE_MLDSA44_COSIGNATURE]), publicKey]);
}
function routMldsa65Material(publicKey: Uint8Array): Uint8Array {
  return concat([
    new Uint8Array([SIGNATURE_TYPE_ROUT_MLDSA65_COSIGNATURE]),
    utf8(ROUT_MLDSA65_IDENTIFIER),
    new Uint8Array([0x00]),
    publicKey,
  ]);
}

export function makeMldsa44VerifierKey(name: string, publicKey: Uint8Array): PqVerifierKey {
  validateCosignerName(name);
  if (publicKey.length !== ML_DSA44_PUBLIC_KEY_BYTES)
    fail("bad-key", "ML-DSA-44 public key must be 1312 bytes");
  return {
    name,
    signatureType: SIGNATURE_TYPE_MLDSA44_COSIGNATURE,
    publicKey: publicKey.slice(),
    keyId: pqKeyId(name, mldsa44Material(publicKey)),
  };
}
export function makeRoutMldsa65VerifierKey(name: string, publicKey: Uint8Array): PqVerifierKey {
  validateCosignerName(name);
  if (publicKey.length !== ML_DSA65_PUBLIC_KEY_BYTES)
    fail("bad-key", "ML-DSA-65 public key must be 1952 bytes");
  return {
    name,
    signatureType: SIGNATURE_TYPE_ROUT_MLDSA65_COSIGNATURE,
    publicKey: publicKey.slice(),
    keyId: pqKeyId(name, routMldsa65Material(publicKey)),
  };
}

/** vkey text form, same shape as Ed25519 vkeys in tlog.ts. */
export function encodePqVerifierKey(key: PqVerifierKey): string {
  const material =
    key.signatureType === SIGNATURE_TYPE_MLDSA44_COSIGNATURE
      ? mldsa44Material(key.publicKey)
      : routMldsa65Material(key.publicKey);
  return `${key.name}+${toHex(key.keyId)}+${base64Encode(material)}`;
}

// --- Cosigning -----------------------------------------------------------------

function seedKeypair(
  seed: Uint8Array,
  alg: typeof ml_dsa44 | typeof ml_dsa65,
): { publicKey: Uint8Array; secretKey: Uint8Array } {
  if (seed.length !== 32) fail("bad-key", "ML-DSA seed must be 32 bytes");
  return alg.keygen(seed);
}

/** Standard C2SP ML-DSA-44 checkpoint cosignature line (type 0x06). */
export function cosignCheckpointMldsa44(
  checkpoint: Checkpoint,
  cosignerName: string,
  seed: Uint8Array,
  timestamp: number,
): NoteSignature {
  const { publicKey, secretKey } = seedKeypair(seed, ml_dsa44);
  try {
    const key = makeMldsa44VerifierKey(cosignerName, publicKey);
    const signature = ml_dsa44.sign(
      cosignedSubtreeMessage(checkpoint, cosignerName, timestamp),
      secretKey,
    );
    return { name: cosignerName, keyId: key.keyId, signature: concat([u64(timestamp), signature]) };
  } finally {
    secretKey.fill(0);
  }
}

/** ROUT ML-DSA-65 checkpoint cosignature line (type 0xff + identifier). */
export function cosignCheckpointRoutMldsa65(
  checkpoint: Checkpoint,
  cosignerName: string,
  seed: Uint8Array,
  timestamp: number,
): NoteSignature {
  const { publicKey, secretKey } = seedKeypair(seed, ml_dsa65);
  try {
    const key = makeRoutMldsa65VerifierKey(cosignerName, publicKey);
    const signature = ml_dsa65.sign(
      routMldsa65CosignatureMessage(checkpoint, cosignerName, timestamp),
      secretKey,
    );
    return { name: cosignerName, keyId: key.keyId, signature: concat([u64(timestamp), signature]) };
  } finally {
    secretKey.fill(0);
  }
}

/**
 * Sign a checkpoint in the ROUT hybrid profile: Ed25519 log signature plus
 * ML-DSA-65 cosignature from the log itself (same name = origin). Both legs
 * are produced together; there is no hybrid-signing entry point that emits
 * only one.
 */
export function signHybridCheckpoint(
  checkpoint: Checkpoint,
  keys: { ed25519Seed: Uint8Array; mldsa65Seed: Uint8Array },
  timestamp: number,
): string {
  requireNoExtensions(checkpoint);
  const note = signCheckpoint(checkpoint, keys.ed25519Seed);
  const pqLine = cosignCheckpointRoutMldsa65(
    checkpoint,
    checkpoint.origin,
    keys.mldsa65Seed,
    timestamp,
  );
  return appendSignatureLine(note, pqLine);
}

// --- Verification ----------------------------------------------------------------

export interface HybridCheckpointPolicy {
  origin: string;
  /** Ed25519 log key (type 0x01), name must equal origin. */
  logKey: VerifierKey;
  /** Pinned ML-DSA-65 cosigners (ROUT profile). At least `pqQuorum` distinct. */
  mldsa65Cosigners: PqVerifierKey[];
  pqQuorum?: number;
  /** Optional standard C2SP ML-DSA-44 cosigners; if listed, quorum applies. */
  mldsa44Cosigners?: PqVerifierKey[];
  mldsa44Quorum?: number;
  maxAgeSeconds?: number;
  maxFutureSeconds?: number;
  nowSeconds?: number;
}

export interface VerifiedHybridCheckpoint {
  checkpoint: Checkpoint;
  mldsa65Cosignatures: { name: string; timestamp: number }[];
  mldsa44Cosignatures: { name: string; timestamp: number }[];
}

function verifyPqCosignatures(
  checkpoint: Checkpoint,
  signatures: readonly NoteSignature[],
  cosigners: readonly PqVerifierKey[],
  kind: "mldsa44" | "mldsa65",
  policy: HybridCheckpointPolicy,
): { name: string; timestamp: number }[] {
  const expectedType =
    kind === "mldsa44"
      ? SIGNATURE_TYPE_MLDSA44_COSIGNATURE
      : SIGNATURE_TYPE_ROUT_MLDSA65_COSIGNATURE;
  const sigBytes = kind === "mldsa44" ? ML_DSA44_SIGNATURE_BYTES : ML_DSA65_SIGNATURE_BYTES;
  const counted = new Map<string, { name: string; timestamp: number }>();
  const seenKeys = new Set<string>();
  for (const cosigner of cosigners) {
    if (cosigner.signatureType !== expectedType)
      fail("bad-policy", `cosigner key type mismatch for ${kind}`);
    const fingerprint = toHex(sha256(cosigner.publicKey));
    if (seenKeys.has(fingerprint)) fail("bad-policy", "same cosigner public key configured twice");
    seenKeys.add(fingerprint);
    for (const signature of signatures) {
      if (signature.name !== cosigner.name || !bytesEqual(signature.keyId, cosigner.keyId))
        continue;
      if (signature.signature.length !== 8 + sigBytes) {
        fail("bad-cosignature", `${kind} cosignature from ${cosigner.name} has wrong length`);
      }
      const timestamp = readU64(signature.signature.slice(0, 8));
      const message =
        kind === "mldsa44"
          ? cosignedSubtreeMessage(checkpoint, cosigner.name, timestamp)
          : routMldsa65CosignatureMessage(checkpoint, cosigner.name, timestamp);
      let ok = false;
      try {
        ok = (kind === "mldsa44" ? ml_dsa44 : ml_dsa65).verify(
          signature.signature.slice(8),
          message,
          cosigner.publicKey,
        );
      } catch {
        ok = false;
      }
      // A line naming a pinned key that fails verification poisons the note.
      if (!ok) fail("bad-cosignature", `${kind} cosignature from ${cosigner.name} does not verify`);
      if (policy.nowSeconds !== undefined) {
        if (timestamp > policy.nowSeconds + (policy.maxFutureSeconds ?? 300)) continue;
        if (
          policy.maxAgeSeconds !== undefined &&
          timestamp < policy.nowSeconds - policy.maxAgeSeconds
        )
          continue;
      }
      counted.set(fingerprint, { name: cosigner.name, timestamp });
    }
  }
  return [...counted.values()];
}

/**
 * Verify a checkpoint in the ROUT hybrid profile. The Ed25519 log signature
 * AND an ML-DSA-65 cosignature quorum are both mandatory; an Ed25519-only
 * checkpoint (the legacy form) is rejected here, never downgraded.
 */
export function verifyHybridCheckpoint(
  note: string,
  policy: HybridCheckpointPolicy,
): VerifiedHybridCheckpoint {
  validateCosignerName(policy.origin);
  if (policy.logKey.name !== policy.origin) fail("bad-policy", "log key name must equal origin");
  const pqQuorum = policy.pqQuorum ?? 1;
  if (!Number.isSafeInteger(pqQuorum) || pqQuorum < 1) {
    fail("bad-policy", "ML-DSA-65 quorum must be at least 1 in the hybrid profile");
  }
  if (pqQuorum > policy.mldsa65Cosigners.length)
    fail("bad-policy", "ML-DSA-65 quorum exceeds cosigners");
  if (policy.maxAgeSeconds !== undefined && policy.nowSeconds === undefined) {
    fail("bad-policy", "nowSeconds is required with maxAgeSeconds");
  }
  const parsed = parseSignedCheckpoint(note);
  const { checkpoint } = parsed;
  if (checkpoint.origin !== policy.origin) fail("wrong-origin", "checkpoint origin mismatch");
  requireNoExtensions(checkpoint);
  verifyLogSignature(parsed, policy.logKey);

  const mldsa65Cosignatures = verifyPqCosignatures(
    checkpoint,
    parsed.note.signatures,
    policy.mldsa65Cosigners,
    "mldsa65",
    policy,
  );
  if (mldsa65Cosignatures.length < pqQuorum) {
    fail(
      "quorum-not-met",
      `hybrid profile requires ${pqQuorum} ML-DSA-65 cosignature(s); got ${mldsa65Cosignatures.length} (Ed25519-only is a downgrade)`,
    );
  }
  let mldsa44Cosignatures: { name: string; timestamp: number }[] = [];
  if (policy.mldsa44Cosigners && policy.mldsa44Cosigners.length > 0) {
    mldsa44Cosignatures = verifyPqCosignatures(
      checkpoint,
      parsed.note.signatures,
      policy.mldsa44Cosigners,
      "mldsa44",
      policy,
    );
    const quorum44 = policy.mldsa44Quorum ?? 1;
    if (mldsa44Cosignatures.length < quorum44) {
      fail(
        "quorum-not-met",
        `ML-DSA-44 quorum not met: ${mldsa44Cosignatures.length} of ${quorum44}`,
      );
    }
  }
  return { checkpoint, mldsa65Cosignatures, mldsa44Cosignatures };
}

/** Public keys for a hybrid log identity, from seeds (key publication). */
export function hybridLogPublicKeys(keys: { ed25519Seed: Uint8Array; mldsa65Seed: Uint8Array }): {
  ed25519: Uint8Array;
  mldsa65: Uint8Array;
} {
  const pq = seedKeypair(keys.mldsa65Seed, ml_dsa65);
  try {
    return { ed25519: ed25519.getPublicKey(keys.ed25519Seed), mldsa65: pq.publicKey.slice() };
  } finally {
    pq.secretKey.fill(0);
  }
}

export { formatSignatureLine };
