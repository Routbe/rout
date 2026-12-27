/**
 * Keyring for never-blind-rotate secrets: kid v1 -> v2 dual-open,
 * idempotent rewrap, pepper dual-verify.
 *
 * Convention (same slots as src/lib/dual-secret.ts):
 *   FOO_KEY           current material — the only value that seals
 *   FOO_KEY_PREVIOUS  previous material — open/verify only, never seals
 *
 * Kid semantics: with no _PREVIOUS the current material is kid `v1`
 * (the legacy population). Once _PREVIOUS is set, current is `v2` and
 * previous is `v1`. New seals always carry the current kid and the
 * suite tag in the ciphertext prefix (`kr2.<kid>.s1.` + base64 body)
 * and bind purpose + kid + caller AAD into the AEAD, so a blob cannot
 * be transplanted to another purpose, row or claimed version. Legacy
 * untagged ciphertext is implicitly v1 and opens with
 * previous-or-current material using the caller's legacy derivation
 * label, byte-identical to the pre-keyring code path.
 *
 * Suite s1 (the only suite that seals): AES-256-GCM-SIV (RFC 8452,
 * nonce-misuse resistant: a repeated nonce leaks only equality of
 * the full (nonce, AAD, plaintext) tuple, never keystream XOR or
 * the authentication key) plus a 32-byte committing tag
 *   T* = SHA-256("rout-kr2-s1-commit" || lp(K) || lp(nonce)
 *                || lp(AAD) || lp(base_ciphertext))
 * verified in constant time before the base AEAD is touched. This
 * is the CTX family (Chan-Rogaway) in its AE-then-hash form: literal
 * CTX replaces the AEAD tag with H(K, N, A, T), which requires a
 * tag-based AE and does not compose with misuse-resistant SIV
 * (whose tag is the synthetic IV); hashing the whole base output
 * instead keeps the black-box MRAE base intact. CMT-4 (commitment
 * to key, nonce, AAD and plaintext) reduces to SHA-256 collision
 * resistance: two distinct input tuples with the same wire output
 * either differ in (K, nonce, AAD) with equal T* (a hash collision,
 * the base ciphertext being identical) or share (K, nonce, AAD)
 * with different plaintexts mapping to one base ciphertext
 * (impossible, GCM-SIV encryption is injective for fixed inputs).
 * AES-GCM-SIV alone is NOT key-committing; neither is XChaCha20-
 * Poly1305, which is also not nonce-misuse resistant. Full wire
 * spec + golden vectors: docs/security/KR2-S1-WIRE-FORMAT.md and
 * src/lib/crypto/keyring-vectors.json.
 *
 * PRODUCTION RULE (hard): kr2 s1 sealing happens ONLY in the Rust
 * Key-Broker (crates/rout-key-broker/src/kr2.rs, PR #347) with
 * hardware AES (AES-NI/VAES or ARMv8 AES, fail-closed -- the
 * broker refuses the software fallback), never with pure-JS AES
 * in V8. @noble/ciphers AES is table-based: no AES-NI and no
 * constant-time guarantee against a co-located cache-timing
 * attacker. The seal APIs below therefore REFUSE s1 sealing
 * (throw / null, fail-closed, no silent legacy downgrade) until a
 * typed broker RPC is wired in its own reviewed PR + generation;
 * kr2S1SealDeterministicConformanceOnly exists solely to reproduce
 * the golden vectors with synthetic material and must never be
 * called with production material or a production nonce. Opening
 * s1 values still runs pure-JS decrypt here so existing/rollback
 * rows stay readable -- that is a named gap the broker-RPC PR must
 * close (typed open op, material out of the app env) before the
 * sealing gate may be turned on in production.
 *
 * The pre-s1 kr2 format (`kr2.<kid>.` + base64 AES-256-GCM ct,
 * SHA-256 derivation, colon-joined AAD) is open-only: it still
 * dual-opens on both the free-form and context paths, reports
 * needsRewrap, and rewrap upgrades it to s1 even at the same kid.
 * It never seals again. Rollback floor after s1 activation is
 * therefore this code: pre-s1 code cannot open s1 rows, so the
 * gate may only be turned on in a generation carrying s1, and a
 * rollback past s1 after activation would strand s1 rows (the
 * gate-off legacy write path below stays rollback-safe only
 * while the gate has never been on).
 *
 * Unknown kid fails closed — never try-all-keys on a tagged blob,
 * that would erase the tag's meaning. Downgrade is refused: rewrap
 * only ever moves v1 -> v2, and is a no-op (idempotent, resumable)
 * on a value already at the current kid.
 *
 * This module never reads a real secret by itself: callers pass the
 * env map, tests pass synthetic material.
 *
 * Env gate (100% no-op until activation): kr2 sealing starts only
 * when ROUT_KEYRING_KR2_SEALING is exactly "1" in the same env map.
 * With the gate unset or any other value the write path is frozen at
 * the pre-keyring behaviour: seals are legacy untagged ciphertext
 * under the v1 material (the _PREVIOUS slot when present, else the
 * current slot) with the legacy derivation and original AAD, the
 * first pepper candidate is the legacy v1 hash, and rewrap returns
 * the row unchanged. A generation carrying only this code therefore
 * writes nothing a rollback to pre-keyring code cannot open. The
 * read path is never gated: dual-open and dual-lookup stay active
 * so turning the gate back off after activation still opens kr2
 * rows. Activation is one deliberate generation: gate "1" together
 * with current=<new> and _PREVIOUS=<old>, per key, on its own GO --
 * and only once the Rust Key-Broker kr2 RPC is wired (above).
 * Turning the gate on before that fails closed on every s1 seal /
 * rewrap instead of sealing with pure-JS AES in V8.
 */

import { gcmsiv } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

export type KeyringEnv = Record<string, string | undefined>;
export type Kid = "v1" | "v2";

export interface Keyring {
  name: string;
  currentKid: Kid;
  /** kid -> material, only for configured slots. */
  materials: Partial<Record<Kid, string>>;
  /** True only when ROUT_KEYRING_KR2_SEALING is exactly "1". */
  sealingEnabled: boolean;
}

/** The one activation switch for kr2 sealing; anything but "1" is off. */
export function keyringSealingEnabled(env: KeyringEnv = process.env): boolean {
  return env["ROUT_KEYRING_KR2_SEALING"] === "1";
}

const enc = new TextEncoder();
const dec = new TextDecoder();

const b64 = (bytes: Uint8Array): string => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
};
const unb64 = (s: string): Uint8Array => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export function readKeyring(
  name: string,
  env: KeyringEnv = process.env,
  minLength = 32,
): Keyring | null {
  const current = env[name]?.trim();
  if (!current || current.length < minLength) return null;
  const sealingEnabled = keyringSealingEnabled(env);
  const previous = env[`${name}_PREVIOUS`]?.trim();
  if (previous && previous !== current) {
    if (previous.length < minLength) return null;
    return { name, currentKid: "v2", materials: { v2: current, v1: previous }, sealingEnabled };
  }
  return { name, currentKid: "v1", materials: { v1: current }, sealingEnabled };
}

export interface KeyringPurpose {
  /** Domain separation label, e.g. "rout-subscriber-aes". */
  label: string;
  /**
   * Pre-keyring derivation label for untagged v1 ciphertext, when it
   * differs from `${label}-v1`. Subscriber legacy is
   * `rout-subscriber-aes-v1:<material>` (SHA-256), so label
   * "rout-subscriber-aes" needs no override; purposes whose legacy
   * derivation was different pass it explicitly.
   */
  legacyLabel?: string;
}

async function aesKey(purpose: KeyringPurpose, kid: Kid, material: string, legacy: boolean): Promise<CryptoKey> {
  const label = legacy ? (purpose.legacyLabel ?? `${purpose.label}-v1`) : `${purpose.label}-${kid}`;
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(`${label}:${material}`));
  return crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
}

const aadBytes = (purpose: KeyringPurpose, kid: Kid, aad: string) =>
  enc.encode(`${purpose.label}:${kid}:${aad}`);

/* ---------- suite s1: AES-256-GCM-SIV + CMT-4 committing tag ----------
 * lp(x) = 4-byte big-endian length || x. Every variable-length field
 * in every s1 encoding is length-prefixed; there are no separator
 * joins to confuse. See docs/security/KR2-S1-WIRE-FORMAT.md. */

const lp = (bytes: Uint8Array): Uint8Array => {
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length);
  out.set(bytes, 4);
  return out;
};
const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const ctEqual = (a: Uint8Array, b: Uint8Array): boolean => {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
};

/** Canonical s1 AAD for the free-form path. Exported for conformance. */
export function kr2FreeFormAad(kid: Kid, purposeLabel: string, aad: string): Uint8Array {
  return concat([enc.encode("rout-kr2-s1-aad"), lp(enc.encode(kid)), lp(enc.encode(purposeLabel)), lp(enc.encode(aad))]);
}

function deriveS1Key(purposeLabel: string, kid: Kid, material: string): Uint8Array {
  return hkdf(
    sha256,
    enc.encode(material),
    enc.encode("rout-kr2-s1"),
    concat([enc.encode("rout-kr2-s1-key"), lp(enc.encode(purposeLabel)), lp(enc.encode(kid))]),
    32,
  );
}

function s1Commitment(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, baseCt: Uint8Array): Uint8Array {
  return sha256(concat([enc.encode("rout-kr2-s1-commit"), lp(key), lp(nonce), lp(aad), lp(baseCt)]));
}

export interface Kr2S1SealInput {
  material: string;
  kid: Kid;
  purposeLabel: string;
  /** Canonical AAD bytes (kr2FreeFormAad / kr2ContextAad). */
  aad: Uint8Array;
  /** Exactly 12 bytes. Deterministic: same input, same wire value. */
  nonce: Uint8Array;
  /** Raw AEAD plaintext bytes (framed bytes on the context path). */
  plaintext: Uint8Array;
}

/**
 * Deterministic s1 seal, exported ONLY for golden-vector /
 * cross-language conformance checks with SYNTHETIC material.
 * Production sealing is Rust-Key-Broker-only (hardware AES, see
 * header); sealWithKeyring / sealWithContext refuse s1 sealing
 * until the broker RPC is wired. Never call this with production
 * material, and never reuse a nonce: GCM-SIV tolerates it but
 * still leaks tuple equality.
 */
export const KR2_S1_SEALING_REQUIRES_RUST_KEY_BROKER =
  "kr2_s1_sealing_requires_rust_key_broker";

export function kr2S1SealDeterministicConformanceOnly(input: Kr2S1SealInput): SealedValue {
  if (input.nonce.length !== 12) throw new Error("kr2 s1 nonce must be 12 bytes");
  const key = deriveS1Key(input.purposeLabel, input.kid, input.material);
  try {
    const baseCt = gcmsiv(key, input.nonce, input.aad).encrypt(input.plaintext);
    const body = concat([baseCt, s1Commitment(key, input.nonce, input.aad, baseCt)]);
    return { ciphertext: `kr2.${input.kid}.s1.${b64(body)}`, iv: b64(input.nonce), kid: input.kid };
  } finally {
    key.fill(0);
  }
}

/**
 * Open an s1 body. The committing tag is verified (constant time)
 * before the base AEAD runs, so a wrong key / nonce / AAD /
 * transplanted body is refused without a decryption oracle step.
 * Null on any mismatch; never throws to the caller.
 */
function s1Open(
  purposeLabel: string, kid: Kid, material: string, aad: Uint8Array, nonce: Uint8Array, body: Uint8Array,
): Uint8Array | null {
  // Minimum body: 16-byte GCM-SIV tag (empty plaintext) + 32-byte T*.
  if (nonce.length !== 12 || body.length < 48) return null;
  const baseCt = body.subarray(0, body.length - 32);
  const commitment = body.subarray(body.length - 32);
  const key = deriveS1Key(purposeLabel, kid, material);
  try {
    if (!ctEqual(s1Commitment(key, nonce, aad, baseCt), commitment)) return null;
    return gcmsiv(key, nonce, aad).decrypt(baseCt);
  } catch {
    return null;
  } finally {
    key.fill(0);
  }
}

type ParsedKr2 = { suite: "s1" | "pre-s1"; kid: Kid; body: Uint8Array };

/** Strict parse: canonical base64 only (re-encode must round-trip). */
function parseKr2(ciphertext: string): ParsedKr2 | null {
  const s1 = /^kr2\.(v1|v2)\.s1\.([A-Za-z0-9+/]+={0,2})$/.exec(ciphertext);
  const old = s1 ? null : /^kr2\.(v1|v2)\.([A-Za-z0-9+/]+={0,2})$/.exec(ciphertext);
  const match = s1 ?? old;
  if (!match) return null;
  try {
    const body = unb64(match[2]!);
    if (b64(body) !== match[2]) return null;
    return { suite: s1 ? "s1" : "pre-s1", kid: match[1] as Kid, body };
  } catch {
    return null;
  }
}

/** Strict nonce parse for s1: canonical base64, exactly 12 bytes. */
function parseNonce(iv: string): Uint8Array | null {
  try {
    const nonce = unb64(iv);
    return nonce.length === 12 && b64(nonce) === iv ? nonce : null;
  } catch {
    return null;
  }
}

export interface SealedValue {
  /** `kr2.<kid>.s1.<base64 body>` — kid + suite travel with the ciphertext. */
  ciphertext: string;
  iv: string;
  kid: Kid;
}

export async function sealWithKeyring(
  ring: Keyring,
  purpose: KeyringPurpose,
  aad: string,
  plaintext: string,
): Promise<SealedValue> {
  if (!ring.sealingEnabled) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    // Gate off: byte-format-identical legacy seal under the v1
    // material, so pre-keyring code (rollback) opens it unchanged.
    const material = ring.materials["v1"]!;
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: enc.encode(aad) },
      await aesKey(purpose, "v1", material, true),
      enc.encode(plaintext),
    );
    return { ciphertext: b64(new Uint8Array(ct)), iv: b64(iv), kid: "v1" };
  }
  // Gate on: s1 sealing is Rust-Key-Broker-only (hardware AES,
  // never pure-JS AES in V8). No broker RPC is wired yet, so
  // refuse fail-closed -- never fall back to legacy or noble AES.
  throw new Error(KR2_S1_SEALING_REQUIRES_RUST_KEY_BROKER);
}

export interface OpenedValue {
  plaintext: string;
  kid: Kid;
  /** True when the value predates the current kid and should rewrap. */
  needsRewrap: boolean;
}

/**
 * Open a tagged (`kr2.<kid>.…`) or legacy untagged value. Legacy AAD
 * is the caller's original AAD string unchanged, so pre-keyring rows
 * open byte-identically. Returns null on any failure (wrong key,
 * unknown kid, transplanted AAD) — callers fail closed on null.
 */
export async function openWithKeyring(
  ring: Keyring,
  purpose: KeyringPurpose,
  aad: string,
  ciphertext: string,
  iv: string,
): Promise<OpenedValue | null> {
  if (!ciphertext || !iv) return null;
  try {
    if (ciphertext.startsWith("kr2.")) {
      const parsed = parseKr2(ciphertext);
      if (!parsed) return null;
      const { kid } = parsed;
      const material = ring.materials[kid];
      if (!material) return null;
      if (parsed.suite === "s1") {
        const nonce = parseNonce(iv);
        if (!nonce) return null;
        const pt = s1Open(purpose.label, kid, material, kr2FreeFormAad(kid, purpose.label, aad), nonce, parsed.body);
        if (!pt) return null;
        return { plaintext: dec.decode(pt), kid, needsRewrap: kid !== ring.currentKid };
      }
      // Pre-s1 kr2 (AES-256-GCM): open-only, always needs rewrap so
      // the row migrates to the committing suite at the next write.
      const pt = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: unb64(iv) as BufferSource, additionalData: aadBytes(purpose, kid, aad) },
        await aesKey(purpose, kid, material, false),
        parsed.body as BufferSource,
      );
      return { plaintext: dec.decode(pt), kid, needsRewrap: true };
    }
    // Legacy untagged = v1, original AAD, legacy derivation.
    const material = ring.materials["v1"];
    if (!material) return null;
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64(iv) as BufferSource, additionalData: enc.encode(aad) },
      await aesKey(purpose, "v1", material, true),
      unb64(ciphertext) as BufferSource,
    );
    return { plaintext: dec.decode(pt), kid: "v1", needsRewrap: ring.currentKid !== "v1" };
  } catch {
    return null;
  }
}

/**
 * Idempotent rewrap: a value already at the current kid/suite is
 * returned unchanged (skip-current). A value needing reseal returns
 * null while s1 sealing is Rust-Key-Broker-only and no broker RPC
 * is wired (compare-and-swap on the old ciphertext stays the
 * caller's DB step once it is). Null = cannot open or cannot
 * reseal here, abort the batch; never overwrite a row that does
 * not verify, and never reseal with pure-JS AES in V8.
 */
export async function rewrapWithKeyring(
  ring: Keyring,
  purpose: KeyringPurpose,
  aad: string,
  ciphertext: string,
  iv: string,
): Promise<SealedValue | null> {
  const opened = await openWithKeyring(ring, purpose, aad, ciphertext, iv);
  if (!opened) return null;
  if (!ring.sealingEnabled) {
    // Gate off: rewrap is a verified no-op, never a kr2 write.
    return { ciphertext, iv, kid: opened.kid };
  }
  if (!opened.needsRewrap) {
    return { ciphertext, iv, kid: opened.kid };
  }
  // Resealing is s1 sealing: Rust-Key-Broker-only, not wired yet.
  // Refuse (abort the batch) instead of resealing with pure-JS AES.
  return null;
}

/* ---------- Pepper / hash dual-verify (class C: cannot rewrap) ---------- */

async function hmacHex(label: string, material: string, preimage: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(`${label}:${material}`), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(preimage));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Hash candidates for dual-lookup during a pepper window:
 * [current-kid hash, previous-kid hash?]. New writes store only the
 * first; lookups must check both until the window closes, or one
 * person becomes two identities mid-rotation. Gate off, the first
 * candidate stays the legacy v1 hash (write path frozen) while the
 * v2 candidate remains lookup-able for rows written while the gate
 * was on.
 */
export async function pepperedHashCandidates(
  ring: Keyring,
  label: string,
  preimage: string,
): Promise<{ kid: Kid; hash: string }[]> {
  const out: { kid: Kid; hash: string }[] = [];
  for (const kid of ["v2", "v1"] as Kid[]) {
    const material = ring.materials[kid];
    if (material) out.push({ kid, hash: await hmacHex(`${label}-${kid}`, material, preimage) });
  }
  // Write kid first: current kid when sealing is enabled, legacy v1
  // while the gate is off.
  const writeKid: Kid = ring.sealingEnabled ? ring.currentKid : "v1";
  return out.sort((a, b) => (a.kid === writeKid ? -1 : b.kid === writeKid ? 1 : 0));
}

/* ---------- kr2 wire format: mandatory context AAD + padding ----------
 *
 * Follow-up to the kid v1->v2 keyring above. The free-form `aad`
 * string of sealWithKeyring lets a caller forget a binding (row,
 * subject, column) and nothing notices. The context API makes the
 * full binding mandatory and canonical:
 *
 *   AAD = "rout-kr2-ctx-v2" || len-prefixed fields, in order:
 *         kid, suite ("s1"), purpose, padding, schema_ver, table,
 *         column, row_id, subject_id
 *
 * Every field is required, non-empty and length-prefixed, so no
 * field-boundary ambiguity ("ab"+"c" vs "a"+"bc") and no silent
 * transplant across table/column/row/subject/purpose/schema/kid:
 * changing any one fails AEAD. `context.purpose` must equal the
 * derivation purpose label, so the AAD purpose and the key
 * derivation can never disagree.
 *
 * Plaintext is framed and padded before encryption, so ciphertext
 * length does not leak exact plaintext length. The frame is
 *   4-byte big-endian plaintext length || UTF-8 || zero padding
 * and the length prefix sits INSIDE the AEAD plaintext: it is
 * authenticated by the AEAD tag and the s1 committing tag, never
 * carried in the AAD or beside the ciphertext where it could be
 * rewritten unauthenticated.
 *
 * The padding mode is fixed per purpose/column, never chosen per
 * call: it is a required field of the column's purpose constant
 * (KeyringContextPurpose, defined once at adoption, like the
 * derivation label), there is no default and no per-seal override,
 * and the mode is bound into the AAD, so a value sealed under one
 * mode never opens under the other and rewrap preserves the mode.
 *   - "padme": PADME bucketing (Barman, lbarman.ch/blog/padme),
 *     64-byte floor — at most ~12% overhead, length hidden within
 *     bucket.
 *   - "fixed": fixed buckets 256/1Ki/4Ki/16Ki/64Ki, for columns
 *     where even the PADME bucket is too revealing. Above 64Ki the
 *     seal refuses instead of silently growing a new bucket.
 *
 * Unpadding is strict canonical: the framed length must be exactly
 * the canonical bucket for the authenticated length prefix under
 * the column's mode, every padding byte must be zero, and the body
 * must be valid UTF-8. A validly-encrypted but non-canonical frame
 * (wrong bucket, non-zero pad, lying length prefix) is refused,
 * not best-effort decoded.
 *
 * Same `kr2.<kid>.s1.` suite and derivation as sealWithKeyring; the
 * distinct AAD domain means a context-sealed value never opens via
 * the free-form path and vice versa. Pre-s1 context seals
 * (`kr2.<kid>.`, ctx-v1 AAD, AES-256-GCM) still dual-open here and
 * report needsRewrap. Sealing is gated exactly like
 * sealWithKeyring, except fail-closed with null instead of a legacy
 * write: a context value written while the gate is off could not be
 * opened by rollback code, so it is never written. Opening is never
 * gated. No caller is migrated by this module alone; adopting the
 * context API per column is its own reviewed change.
 */

export interface KeyringContext {
  /** Wire/schema version of the sealed column; integer >= 1. */
  schemaVer: number;
  table: string;
  column: string;
  rowId: string;
  subjectId: string;
  /** Must equal the KeyringPurpose label used for derivation. */
  purpose: string;
}

export type KeyringPadding = "padme" | "fixed";

/**
 * Purpose for the context API: derivation label plus the padding
 * mode fixed for that purpose/column. Defined once per column at
 * adoption; seal/open/rewrap all take the same constant, so the
 * mode cannot vary per call or drift between write and read path.
 */
export interface KeyringContextPurpose extends KeyringPurpose {
  padding: KeyringPadding;
}

const CTX_DOMAIN = "rout-kr2-ctx-v2";
const CTX_DOMAIN_V1 = "rout-kr2-ctx-v1";
const FIXED_BUCKETS = [256, 1024, 4096, 16384, 65536] as const;

function validContext(ctx: KeyringContext, purpose: KeyringContextPurpose): boolean {
  if (!Number.isInteger(ctx.schemaVer) || ctx.schemaVer < 1 || ctx.schemaVer > 2 ** 31 - 1) return false;
  if (ctx.purpose !== purpose.label) return false;
  if (purpose.padding !== "padme" && purpose.padding !== "fixed") return false;
  for (const field of [ctx.table, ctx.column, ctx.rowId, ctx.subjectId, ctx.purpose]) {
    if (!field || field.length > 256 || field.includes("\0")) return false;
  }
  return true;
}

/** Canonical s1 context AAD. Exported for conformance vectors. */
export function kr2ContextAad(kid: Kid, purpose: KeyringContextPurpose, ctx: KeyringContext): Uint8Array {
  const fields = [
    kid, "s1", ctx.purpose, purpose.padding, String(ctx.schemaVer),
    ctx.table, ctx.column, ctx.rowId, ctx.subjectId,
  ];
  return concat([enc.encode(CTX_DOMAIN), ...fields.map((field) => lp(enc.encode(field)))]);
}

/** Pre-s1 context AAD (ctx-v1, no suite field): dual-open only. */
function contextAadV1(kid: Kid, purpose: KeyringContextPurpose, ctx: KeyringContext): Uint8Array {
  const fields = [
    kid, ctx.purpose, purpose.padding, String(ctx.schemaVer),
    ctx.table, ctx.column, ctx.rowId, ctx.subjectId,
  ];
  return concat([enc.encode(CTX_DOMAIN_V1), ...fields.map((field) => lp(enc.encode(field)))]);
}

/** PADME padded length for a framed plaintext of `length` bytes. */
export function padmeLength(length: number): number {
  if (length <= 1) return length;
  const exponent = Math.floor(Math.log2(length));
  const significant = Math.floor(Math.log2(exponent)) + 1;
  const lastBits = exponent - significant;
  if (lastBits <= 0) return length;
  const mask = 2 ** lastBits - 1;
  return (length + mask) & ~mask;
}

function paddedLength(framed: number, padding: KeyringPadding): number | null {
  if (padding === "fixed") return FIXED_BUCKETS.find((bucket) => bucket >= framed) ?? null;
  return Math.max(64, padmeLength(framed));
}

function framePlaintext(plaintext: string, padding: KeyringPadding): Uint8Array | null {
  const body = enc.encode(plaintext);
  const total = paddedLength(4 + body.length, padding);
  if (total === null) return null;
  const framed = new Uint8Array(total);
  new DataView(framed.buffer).setUint32(0, body.length);
  framed.set(body, 4);
  return framed;
}

const strictDec = new TextDecoder("utf-8", { fatal: true });

/**
 * Strict canonical unpad. The length prefix is read from inside
 * the authenticated plaintext; the framed total must then be
 * exactly the canonical bucket for 4 + length under the column's
 * fixed mode (no larger, smaller or off-bucket frame, even when
 * validly encrypted), padding must be all zero, and the body must
 * be valid UTF-8. Anything else is tampering or framing confusion,
 * never a valid seal from this module.
 */
function unframePlaintext(framed: Uint8Array, padding: KeyringPadding): string | null {
  if (framed.length < 4) return null;
  const length = new DataView(framed.buffer, framed.byteOffset).getUint32(0);
  if (length > framed.length - 4) return null;
  if (paddedLength(4 + length, padding) !== framed.length) return null;
  for (let i = 4 + length; i < framed.length; i++) if (framed[i] !== 0) return null;
  try {
    return strictDec.decode(framed.subarray(4, 4 + length));
  } catch {
    return null;
  }
}

/**
 * Seal with mandatory context AAD + padding. Null (fail closed)
 * when the kr2 gate is off, the context is invalid, fixed-bucket
 * padding would exceed the largest bucket -- and, while s1 sealing
 * is Rust-Key-Broker-only with no broker RPC wired, always: this
 * function never seals with pure-JS AES in V8.
 */
export async function sealWithContext(
  ring: Keyring,
  purpose: KeyringContextPurpose,
  context: KeyringContext,
  plaintext: string,
): Promise<SealedValue | null> {
  if (!ring.sealingEnabled || !validContext(context, purpose)) return null;
  if (!framePlaintext(plaintext, purpose.padding)) return null;
  if (!ring.materials[ring.currentKid]) return null;
  // Valid seal request, wrong place: production s1 sealing belongs
  // to the Rust Key-Broker (hardware AES). Refuse fail-closed.
  return null;
}

/** Open a context-sealed value; null on any context/kid/tamper mismatch. */
export async function openWithContext(
  ring: Keyring,
  purpose: KeyringContextPurpose,
  context: KeyringContext,
  ciphertext: string,
  iv: string,
): Promise<OpenedValue | null> {
  if (!ciphertext || !iv || !validContext(context, purpose)) return null;
  const parsed = parseKr2(ciphertext);
  if (!parsed) return null;
  const { kid } = parsed;
  const material = ring.materials[kid];
  if (!material) return null;
  try {
    let framed: Uint8Array | null;
    if (parsed.suite === "s1") {
      const nonce = parseNonce(iv);
      if (!nonce) return null;
      framed = s1Open(purpose.label, kid, material, kr2ContextAad(kid, purpose, context), nonce, parsed.body);
    } else {
      // Pre-s1 context seal: AES-256-GCM under the ctx-v1 AAD.
      framed = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: unb64(iv) as BufferSource, additionalData: contextAadV1(kid, purpose, context) as BufferSource },
          await aesKey(purpose, kid, material, false),
          parsed.body as BufferSource,
        ),
      );
    }
    if (!framed) return null;
    const plaintext = unframePlaintext(framed, purpose.padding);
    if (plaintext === null) return null;
    return {
      plaintext, kid,
      needsRewrap: parsed.suite !== "s1" || kid !== ring.currentKid,
    };
  } catch {
    return null;
  }
}

/** Idempotent context rewrap, verified before the caller persists it. */
export async function rewrapWithContext(
  ring: Keyring,
  purpose: KeyringContextPurpose,
  context: KeyringContext,
  ciphertext: string,
  iv: string,
): Promise<SealedValue | null> {
  const opened = await openWithContext(ring, purpose, context, ciphertext, iv);
  if (!opened) return null;
  if (!ring.sealingEnabled || !opened.needsRewrap) return { ciphertext, iv, kid: opened.kid };
  // Resealing is s1 sealing: Rust-Key-Broker-only, not wired yet.
  return null;
}
