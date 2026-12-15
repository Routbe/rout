/**
 * RVE1 vault envelope: hybrid post-quantum public-key encryption.
 *
 *   KEM   ML-KEM-1024 (FIPS 203) + X25519, combined with the KitchenSink
 *         construction: HKDF over both shared secrets, both ciphertexts and
 *         both public keys, so the key stays secret while EITHER half holds.
 *         Implemented in Rust (crates/rout-crypto-core, ml-kem + x25519-dalek
 *         + sha3) and executed via the pinned WASM engine
 *         (src/lib/crypto-core/engine.ts), byte-compatible with the former
 *         noble construction; this file keeps only policy and types.
 *   AEAD  XChaCha20-Poly1305 with a fresh 32-byte key per envelope and a
 *         random 24-byte nonce.
 *
 * Layout (all fixed except the AEAD body):
 *   0   4    magic "RVE1" (checked by db/0221)
 *   4   1    suite (1 = this construction)
 *   5   1    token kind (1 vtk, 2 vcc, 3 mpc, 4 sdm; booking blobs 5 bkh, 6 bkg; 7 opk; 8 pak;
 *            9 hsk host ratchet state SK_t || epoch, member device only, Stap 7f / db/0273;
 *            10 wsk workspace key, 11 wq workspace question, 12 wa workspace answer, db/0285)
 *   6   1    key holder (1 server vault, 2 member device, 3 shard factor, 4 booking guest)
 *   7   16   recipient key id = SHA-256("rout.rve1.kid" || publicKey)[0..16)
 *   23  1600 hybrid KEM ciphertext (ML-KEM-1024 1568 || X25519 32)
 *   1623 24  nonce
 *   1647 n+16 XChaCha20-Poly1305(plaintext), tag included
 * AAD = bytes 0..1647 || u16 length || UTF-8 context. The context binds the
 * envelope to its owner and purpose, so a blob moved to another member or
 * another field no longer opens.
 *
 * Who may hold the decryption key is fixed per kind (owner decision):
 * vtk and sdm the server vault, vcc only the member's device, mpc only the
 * shard's own factor. Booking blobs (booking-seal.ts, never stored in the
 * vault): bkh only the host's device, bkg only the guest's own link key.
 * The OPAQUE server setup (opk, db/0270) is held only by the server
 * vault and is never a vault token; the same holds for passkey attestation
 * metadata (pak, Stap 5, db-pending/0271). Sealing to, or opening as, any other
 * holder is refused.
 *
 * Every opening failure throws the same EnvelopeError: no oracle about which
 * check failed. Shared secrets and derived keys are wiped in `finally`; the
 * caller owns (and must wipe) its secret key and the returned plaintext.
 */
import { cryptoCall, engineEntropy } from "@/lib/crypto-core/engine";
import type { OpaqueTokenKind } from "@/lib/vault/token-boundary";

export const RVE1_SUITE_LABEL =
  "ROUT-RVE1-KitchenSink-KEM(ML-KEM-1024,X25519)-XOF(SHAKE256)-KDF(HKDF-SHA-512)";

export type KeyHolder = "server_vault" | "member_device" | "shard_factor" | "booking_guest";

/** End-to-end encrypted booking blobs: host copy and guest copy. Never vault tokens. */
export const BOOKING_ENVELOPE_KINDS = ["bkh", "bkg"] as const;
export type BookingEnvelopeKind = (typeof BOOKING_ENVELOPE_KINDS)[number];
/** Server-held system secrets that are not vault tokens: the OPAQUE server setup. */
export const SYSTEM_ENVELOPE_KINDS = ["opk", "pak"] as const;
export type SystemEnvelopeKind = (typeof SYSTEM_ENVELOPE_KINDS)[number];
/** Forward-secure host booking key state (Stap 7f, forward-secure.ts): SK_t || epoch. */
export const HOST_KEY_ENVELOPE_KINDS = ["hsk"] as const;
export type HostKeyEnvelopeKind = (typeof HOST_KEY_ENVELOPE_KINDS)[number];
/**
 * Workspace group encryption (db/0285): `wsk` carries the workspace's own key sealed
 * to one manager's device, `wq` one anonymous question sealed to that workspace key, and `wa`
 * the private answer sealed back to the visitor's own reply key.
 */
export const WORKSPACE_ENVELOPE_KINDS = ["wsk", "wq", "wa"] as const;
export type WorkspaceEnvelopeKind = (typeof WORKSPACE_ENVELOPE_KINDS)[number];
export type EnvelopeKind =
  | OpaqueTokenKind
  | BookingEnvelopeKind
  | SystemEnvelopeKind
  | HostKeyEnvelopeKind
  | WorkspaceEnvelopeKind;

/** Owner-confirmed policy: who may ever decrypt each kind. */
export const KIND_KEY_HOLDER: Readonly<Record<OpaqueTokenKind, KeyHolder>> = Object.freeze({
  vtk: "server_vault",
  vcc: "member_device",
  mpc: "shard_factor",
  sdm: "server_vault",
});

/** Owner requirement (2026-11-13): no server-side holder can ever open a booking blob. */
export const BOOKING_KIND_KEY_HOLDER: Readonly<Record<BookingEnvelopeKind, KeyHolder>> =
  Object.freeze({
    bkh: "member_device",
    bkg: "booking_guest",
  });

/** Owner decision (Stap 3): the OPAQUE setup opens only inside the server vault. */
export const SYSTEM_KIND_KEY_HOLDER: Readonly<Record<SystemEnvelopeKind, KeyHolder>> =
  Object.freeze({
    opk: "server_vault",
    /** Owner decision (Stap 5): passkey attestation metadata opens only inside the server vault. */
    pak: "server_vault",
  });

/**
 * Owner decision (Stap 7f, superseding 7e): SK_t opens only on the host's own
 * device, never in the server vault or under ROUT_VAULT_KEK.
 */
export const HOST_KEY_KIND_KEY_HOLDER: Readonly<Record<HostKeyEnvelopeKind, KeyHolder>> =
  Object.freeze({
    hsk: "member_device",
  });

/**
 * Owner decision (step 2, 2026-11-16): the workspace key and every question filed against it
 * open only on a manager's own device -- never in the server vault. A private answer opens
 * only on the visitor's own reply key, which lives in their link fragment.
 */
export const WORKSPACE_KIND_KEY_HOLDER: Readonly<Record<WorkspaceEnvelopeKind, KeyHolder>> =
  Object.freeze({
    wsk: "member_device",
    wq: "member_device",
    wa: "booking_guest",
  });

function holderOf(kind: EnvelopeKind): KeyHolder | undefined {
  if (Object.hasOwn(KIND_KEY_HOLDER, kind)) return KIND_KEY_HOLDER[kind as OpaqueTokenKind];
  if (Object.hasOwn(SYSTEM_KIND_KEY_HOLDER, kind))
    return SYSTEM_KIND_KEY_HOLDER[kind as SystemEnvelopeKind];
  if (Object.hasOwn(BOOKING_KIND_KEY_HOLDER, kind))
    return BOOKING_KIND_KEY_HOLDER[kind as BookingEnvelopeKind];
  if (Object.hasOwn(HOST_KEY_KIND_KEY_HOLDER, kind))
    return HOST_KEY_KIND_KEY_HOLDER[kind as HostKeyEnvelopeKind];
  if (Object.hasOwn(WORKSPACE_KIND_KEY_HOLDER, kind))
    return WORKSPACE_KIND_KEY_HOLDER[kind as WorkspaceEnvelopeKind];
  return undefined;
}

const KIND_CODE: Readonly<Record<EnvelopeKind, number>> = Object.freeze({
  vtk: 1,
  vcc: 2,
  mpc: 3,
  sdm: 4,
  bkh: 5,
  bkg: 6,
  opk: 7,
  pak: 8,
  hsk: 9,
  wsk: 10,
  wq: 11,
  wa: 12,
});
const HOLDER_CODE: Readonly<Record<KeyHolder, number>> = Object.freeze({
  server_vault: 1,
  member_device: 2,
  shard_factor: 3,
  booking_guest: 4,
});

const OFF_BODY = 1647; // magic4 suite1 kind1 holder1 kid16 kem1600 nonce24
const TAG_LEN = 16;
/** Same bounds as the database check in db/0221. */
export const ENVELOPE_MIN_BYTES = OFF_BODY + TAG_LEN;
export const ENVELOPE_MAX_BYTES = 65_536;
export const ENVELOPE_MAX_PLAINTEXT = ENVELOPE_MAX_BYTES - ENVELOPE_MIN_BYTES;
const CONTEXT_MAX_BYTES = 1024;

export const PUBLIC_KEY_BYTES = 1600; // ML-KEM-1024 1568 || X25519 32
export const SECRET_KEY_BYTES = 32; // seed, expanded by SHAKE256 into both secret keys

export class EnvelopeError extends Error {
  constructor() {
    super("envelope_invalid");
    this.name = "EnvelopeError";
  }
}
export class EnvelopePolicyError extends Error {
  constructor(
    message:
      | "holder_not_allowed_for_kind"
      | "plaintext_too_large"
      | "context_invalid"
      | "public_key_invalid",
  ) {
    super(message);
    this.name = "EnvelopePolicyError";
  }
}

export type RecipientKeys = {
  holder: KeyHolder;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  kid: Uint8Array;
};

function checkContext(context: string): void {
  const bytes = new TextEncoder().encode(context);
  if (context.length === 0 || bytes.length > CONTEXT_MAX_BYTES)
    throw new EnvelopePolicyError("context_invalid");
}

function policyFromCode(code: number): EnvelopePolicyError | null {
  switch (code) {
    case -21:
      return new EnvelopePolicyError("holder_not_allowed_for_kind");
    case -22:
      return new EnvelopePolicyError("plaintext_too_large");
    case -23:
      return new EnvelopePolicyError("context_invalid");
    case -24:
      return new EnvelopePolicyError("public_key_invalid");
    default:
      return null;
  }
}

export function keyId(publicKey: Uint8Array): Uint8Array {
  const r = cryptoCall(14, [publicKey]);
  if (r.code !== 0) throw new EnvelopeError();
  return r.fields[0]!;
}

/** New recipient key pair for a holder. The 32-byte secret key is the whole secret. */
export function generateRecipientKeys(holder: KeyHolder, seed?: Uint8Array): RecipientKeys {
  const secretKey = seed ? seed.slice() : engineEntropy(SECRET_KEY_BYTES);
  const r = cryptoCall(11, [secretKey]);
  if (r.code !== 0) throw new EnvelopeError();
  return { holder, publicKey: r.fields[0]!, secretKey, kid: r.fields[1]! };
}

/** Public key for a secret key (used to check the key id when opening). */
export function publicKeyOf(secretKey: Uint8Array): Uint8Array {
  const r = cryptoCall(11, [secretKey]);
  if (r.code !== 0) throw new EnvelopeError();
  return r.fields[0]!;
}

export function sealEnvelope(input: {
  kind: EnvelopeKind;
  holder: KeyHolder;
  recipientPublicKey: Uint8Array;
  plaintext: Uint8Array;
  context: string;
}): Uint8Array {
  const { kind, holder, recipientPublicKey, plaintext } = input;
  if (holderOf(kind) !== holder) throw new EnvelopePolicyError("holder_not_allowed_for_kind");
  if (plaintext.length > ENVELOPE_MAX_PLAINTEXT)
    throw new EnvelopePolicyError("plaintext_too_large");
  if (recipientPublicKey.length !== PUBLIC_KEY_BYTES)
    throw new EnvelopePolicyError("public_key_invalid");
  checkContext(input.context);
  const nonce = engineEntropy(24);
  const entropy = engineEntropy(64);
  try {
    const r = cryptoCall(12, [
      new Uint8Array([KIND_CODE[kind]]),
      new Uint8Array([HOLDER_CODE[holder]]),
      recipientPublicKey,
      plaintext,
      input.context,
      nonce,
      entropy,
    ]);
    if (r.code !== 0) throw policyFromCode(r.code) ?? new EnvelopeError();
    return r.fields[0]!;
  } finally {
    nonce.fill(0);
    entropy.fill(0);
  }
}

/** Recipient key id of an envelope (a copy), to pick the right key before opening. */
export function envelopeKeyId(envelope: Uint8Array): Uint8Array {
  const r = cryptoCall(15, [envelope]);
  if (r.code !== 0) throw new EnvelopeError();
  return r.fields[0]!;
}

/** Opens an envelope as `holder`. Throws EnvelopeError on any mismatch or tamper. */
export function openEnvelope(input: {
  envelope: Uint8Array;
  expectedKind: EnvelopeKind;
  holder: KeyHolder;
  secretKey: Uint8Array;
  context: string;
}): Uint8Array {
  const { envelope, expectedKind, holder, secretKey } = input;
  // Policy errors are programming errors on our side, not attacker input: keep them distinct.
  if (holderOf(expectedKind) !== holder)
    throw new EnvelopePolicyError("holder_not_allowed_for_kind");
  checkContext(input.context);
  const r = cryptoCall(13, [
    new Uint8Array([KIND_CODE[expectedKind]]),
    new Uint8Array([HOLDER_CODE[holder]]),
    envelope,
    secretKey,
    input.context,
  ]);
  if (r.code !== 0) throw policyFromCode(r.code) ?? new EnvelopeError();
  return r.fields[0]!;
}
