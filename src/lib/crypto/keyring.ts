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
 * previous is `v1`. New seals always carry the current kid in the
 * ciphertext prefix (`kr2.<kid>.` + base64 ct) and bind purpose + kid
 * + caller AAD into the AEAD, so a blob cannot be transplanted to
 * another purpose, row or claimed version. Legacy untagged ciphertext
 * is implicitly v1 and opens with previous-or-current material using
 * the caller's legacy derivation label, byte-identical to the
 * pre-keyring code path.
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
 * with current=<new> and _PREVIOUS=<old>, per key, on its own GO.
 */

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

export interface SealedValue {
  /** `kr2.<kid>.<base64 ct>` — kid travels with the ciphertext. */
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
  const iv = crypto.getRandomValues(new Uint8Array(12));
  if (!ring.sealingEnabled) {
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
  const kid = ring.currentKid;
  const material = ring.materials[kid]!;
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aadBytes(purpose, kid, aad) },
    await aesKey(purpose, kid, material, false),
    enc.encode(plaintext),
  );
  return { ciphertext: `kr2.${kid}.${b64(new Uint8Array(ct))}`, iv: b64(iv), kid };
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
    const tagged = /^kr2\.(v1|v2)\.([A-Za-z0-9+/=]+)$/.exec(ciphertext);
    if (ciphertext.startsWith("kr2.") && !tagged) return null;
    if (tagged) {
      const kid = tagged[1] as Kid;
      const material = ring.materials[kid];
      if (!material) return null;
      const pt = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: unb64(iv) as BufferSource, additionalData: aadBytes(purpose, kid, aad) },
        await aesKey(purpose, kid, material, false),
        unb64(tagged[2]!) as BufferSource,
      );
      return { plaintext: dec.decode(pt), kid, needsRewrap: kid !== ring.currentKid };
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
 * Idempotent rewrap: a value already at the current kid is returned
 * unchanged (skip-current), a v1 value is opened, re-sealed under v2
 * and verified by opening the new value and comparing plaintext
 * before the caller persists it (compare-and-swap on the old
 * ciphertext stays the caller's DB step). Null = cannot open, abort
 * the batch; never overwrite a row that does not verify.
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
  const resealed = await sealWithKeyring(ring, purpose, aad, opened.plaintext);
  const verify = await openWithKeyring(ring, purpose, aad, resealed.ciphertext, resealed.iv);
  if (!verify || verify.plaintext !== opened.plaintext || verify.kid !== ring.currentKid) {
    return null;
  }
  return resealed;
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
 *   AAD = "rout-kr2-ctx-v1" || len-prefixed fields, in order:
 *         kid, purpose, padding, schema_ver, table, column, row_id,
 *         subject_id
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
 * authenticated by the GCM tag, never carried in the AAD or beside
 * the ciphertext where it could be rewritten unauthenticated.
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
 * Same `kr2.<kid>.` prefix and derivation as sealWithKeyring; the
 * distinct AAD domain means a context-sealed value never opens via
 * the free-form path and vice versa. Sealing is gated exactly like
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

const CTX_DOMAIN = "rout-kr2-ctx-v1";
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

function contextAad(kid: Kid, purpose: KeyringContextPurpose, ctx: KeyringContext): Uint8Array {
  const fields = [
    kid, ctx.purpose, purpose.padding, String(ctx.schemaVer),
    ctx.table, ctx.column, ctx.rowId, ctx.subjectId,
  ];
  const parts = [enc.encode(CTX_DOMAIN)];
  for (const field of fields) {
    const bytes = enc.encode(field);
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, bytes.length);
    parts.push(len, bytes);
  }
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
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
 * Seal with mandatory context AAD + padding. Null (fail closed) when
 * the kr2 gate is off, the context is invalid, or fixed-bucket
 * padding would exceed the largest bucket.
 */
export async function sealWithContext(
  ring: Keyring,
  purpose: KeyringContextPurpose,
  context: KeyringContext,
  plaintext: string,
): Promise<SealedValue | null> {
  if (!ring.sealingEnabled || !validContext(context, purpose)) return null;
  const framed = framePlaintext(plaintext, purpose.padding);
  if (!framed) return null;
  const kid = ring.currentKid;
  const material = ring.materials[kid];
  if (!material) return null;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: contextAad(kid, purpose, context) as BufferSource },
    await aesKey(purpose, kid, material, false),
    framed as BufferSource,
  );
  return { ciphertext: `kr2.${kid}.${b64(new Uint8Array(ct))}`, iv: b64(iv), kid };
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
  const tagged = /^kr2\.(v1|v2)\.([A-Za-z0-9+/=]+)$/.exec(ciphertext);
  if (!tagged) return null;
  const kid = tagged[1] as Kid;
  const material = ring.materials[kid];
  if (!material) return null;
  try {
    const framed = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: unb64(iv) as BufferSource, additionalData: contextAad(kid, purpose, context) as BufferSource },
        await aesKey(purpose, kid, material, false),
        unb64(tagged[2]!) as BufferSource,
      ),
    );
    const plaintext = unframePlaintext(framed, purpose.padding);
    if (plaintext === null) return null;
    return { plaintext, kid, needsRewrap: kid !== ring.currentKid };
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
  // Reseal under the same purpose constant: mode is preserved.
  const resealed = await sealWithContext(ring, purpose, context, opened.plaintext);
  if (!resealed) return null;
  const verify = await openWithContext(ring, purpose, context, resealed.ciphertext, resealed.iv);
  if (!verify || verify.plaintext !== opened.plaintext || verify.kid !== ring.currentKid) return null;
  return resealed;
}
