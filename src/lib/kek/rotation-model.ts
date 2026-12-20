/**
 * Reference model for docs/security/kek-rotation-spec.md — synthetic proof
 * only. Dependency-free (WebCrypto), no env, no DB, no network, and NOT
 * imported by any runtime code path. It exists so CI proves the rotation
 * protocol invariants (kid dual-read, idempotent batch rewrap with
 * verify-by-open integrity, journal rollback, pepper dual-verify and
 * dual-lookup uniqueness) before any production wiring is reviewed.
 *
 * Keys are passed in by the caller; tests derive them from fixed synthetic
 * strings. Never pass a real secret to this module.
 */

export type Kid = "v1" | "v2";
export type PepperVersion = "pv1" | "pv2";

export class RotationError extends Error {
  constructor() {
    super("rotation_refused");
    this.name = "RotationError";
  }
}

const enc = new TextEncoder();
const dec = new TextDecoder();

const b64 = (bytes: Uint8Array): string => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
};
const unb64 = (s: string): Uint8Array => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
  return [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Derive a synthetic AES-256-GCM KEK from caller-supplied material. */
export async function syntheticKek(material: string): Promise<CryptoKey> {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(`rout.rotation-model.kek:${material}`));
  return crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export type SealedRow = {
  id: string;
  kid: Kid;
  iv: string;
  ciphertext: string;
};

function aad(purpose: string, kid: Kid, rowId: string): Uint8Array {
  return enc.encode(`rout.kek.${purpose}.${kid}:${rowId}`);
}

export type Keyring = Partial<Record<Kid, CryptoKey>> & { current: Kid };

/** Writes always use the current kid. */
export async function sealRow(
  keyring: Keyring,
  purpose: string,
  rowId: string,
  plaintext: string,
): Promise<SealedRow> {
  const kid = keyring.current;
  const key = keyring[kid];
  if (!key) throw new RotationError();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad(purpose, kid, rowId) as BufferSource },
    key,
    enc.encode(plaintext),
  );
  return { id: rowId, kid, iv: b64(iv), ciphertext: b64(new Uint8Array(ct)) };
}

/**
 * Dual-read: dispatch on the kid tag only. Unknown/absent kid in the
 * keyring fails closed; a tagged blob is never tried against other keys.
 */
export async function openRow(keyring: Keyring, purpose: string, row: SealedRow): Promise<string> {
  const key = keyring[row.kid];
  if (!key) throw new RotationError();
  try {
    const pt = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: unb64(row.iv) as BufferSource,
        additionalData: aad(purpose, row.kid, row.id) as BufferSource,
      },
      key,
      unb64(row.ciphertext) as BufferSource,
    );
    return dec.decode(pt);
  } catch {
    throw new RotationError();
  }
}

export type JournalEntry = {
  id: string;
  fromKid: Kid;
  toKid: Kid;
  plaintextSha256: string;
  /** The exact previous row, for CAS checks and journal rollback. */
  previous: SealedRow;
};

export type BatchResult = {
  rows: SealedRow[];
  journal: JournalEntry[];
  rewrapped: number;
  skippedAlreadyCurrent: number;
  casConflicts: string[];
};

const kidRank: Record<Kid, number> = { v1: 1, v2: 2 };

/**
 * Idempotent batch rewrap to the keyring's current kid.
 *
 * - Rows already at the current kid are skipped untouched, so a second
 *   run (or a resumed run) is a no-op for them.
 * - Each rewrapped row is verified by opening the new value and comparing
 *   the plaintext hash against the hash taken before rewrap.
 * - `expected` is the compare-and-swap guard: if a row no longer holds the
 *   exact value the inventory saw, it is left readable and reported as a
 *   CAS conflict for the next sweep, never overwritten.
 * - Downgrade (current kid lower than a row's kid) is refused outside the
 *   journalled rollback path.
 */
export async function rewrapBatch(
  keyring: Keyring,
  purpose: string,
  rows: SealedRow[],
  expected?: Map<string, SealedRow>,
): Promise<BatchResult> {
  const out: SealedRow[] = [];
  const journal: JournalEntry[] = [];
  const casConflicts: string[] = [];
  let rewrapped = 0;
  let skippedAlreadyCurrent = 0;

  for (const row of rows) {
    if (kidRank[row.kid] > kidRank[keyring.current]) throw new RotationError();
    if (row.kid === keyring.current) {
      skippedAlreadyCurrent++;
      out.push(row);
      continue;
    }
    const seen = expected?.get(row.id);
    if (seen && (seen.kid !== row.kid || seen.ciphertext !== row.ciphertext || seen.iv !== row.iv)) {
      casConflicts.push(row.id);
      out.push(row);
      continue;
    }
    const plaintext = await openRow(keyring, purpose, row);
    const hashBefore = await sha256Hex(enc.encode(plaintext));
    const next = await sealRow(keyring, purpose, row.id, plaintext);
    const reopened = await openRow(keyring, purpose, next);
    if ((await sha256Hex(enc.encode(reopened))) !== hashBefore) throw new RotationError();
    journal.push({ id: row.id, fromKid: row.kid, toKid: next.kid, plaintextSha256: hashBefore, previous: row });
    rewrapped++;
    out.push(next);
  }
  return { rows: out, journal, rewrapped, skippedAlreadyCurrent, casConflicts };
}

/**
 * Journal rollback: restore the exact previous rows. Only valid while the
 * old kid is still in the keyring (dual-read window); after old-key
 * destruction there is no rollback, by design.
 */
export async function rollbackBatch(
  keyring: Keyring,
  purpose: string,
  rows: SealedRow[],
  journal: JournalEntry[],
): Promise<SealedRow[]> {
  const byId = new Map(journal.map((entry) => [entry.id, entry]));
  const out: SealedRow[] = [];
  for (const row of rows) {
    const entry = byId.get(row.id);
    if (!entry) {
      out.push(row);
      continue;
    }
    const restored = entry.previous;
    const plaintext = await openRow(keyring, purpose, restored);
    if ((await sha256Hex(enc.encode(plaintext))) !== entry.plaintextSha256) throw new RotationError();
    out.push(restored);
  }
  return out;
}

// ---------------------------------------------------------------- peppers

async function pepperHash(version: PepperVersion, pepper: string, preimage: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(pepper),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, enc.encode(`rout.pepper.${version}:${preimage}`)),
  );
  return `${version}:${[...mac].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

export type PepperRing = Partial<Record<PepperVersion, string>> & { current: PepperVersion };

export async function hashWithPepper(ring: PepperRing, preimage: string): Promise<string> {
  const pepper = ring[ring.current];
  if (!pepper) throw new RotationError();
  return pepperHash(ring.current, pepper, preimage);
}

function parsePepperHash(stored: string): { version: PepperVersion; value: string } {
  const match = /^(pv1|pv2):([0-9a-f]{64})$/.exec(stored);
  if (match) return { version: match[1] as PepperVersion, value: stored };
  // Legacy untagged hashes are implicitly pv1.
  if (/^[0-9a-f]{64}$/.test(stored)) return { version: "pv1", value: `pv1:${stored}` };
  throw new RotationError();
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * Dual-verify with rehash-on-present: a presented preimage verifies against
 * either version during the window; on success under an old version the
 * caller gets the upgraded current-version hash to store.
 */
export async function verifyPepper(
  ring: PepperRing,
  stored: string,
  presented: string,
): Promise<{ ok: boolean; upgradedHash: string | null }> {
  const { version, value } = parsePepperHash(stored);
  const pepper = ring[version];
  if (!pepper) throw new RotationError();
  const candidate = await pepperHash(version, pepper, presented);
  if (!constantTimeEqual(candidate, value)) return { ok: false, upgradedHash: null };
  if (version === ring.current) return { ok: true, upgradedHash: null };
  return { ok: true, upgradedHash: await hashWithPepper(ring, presented) };
}

/**
 * Dual-lookup uniqueness: during a uniqueness-pepper window the same
 * preimage must collide whether it was registered under pv1 or pv2.
 * Returns the stored identifier it collides with, or null.
 */
export async function findUniquenessCollision(
  ring: PepperRing,
  storedIdentifiers: string[],
  preimage: string,
): Promise<string | null> {
  const candidates = new Set<string>();
  for (const version of ["pv1", "pv2"] as PepperVersion[]) {
    const pepper = ring[version];
    if (pepper) candidates.add(await pepperHash(version, pepper, preimage));
  }
  for (const stored of storedIdentifiers) {
    const { value } = parsePepperHash(stored);
    if (candidates.has(value)) return stored;
  }
  return null;
}
