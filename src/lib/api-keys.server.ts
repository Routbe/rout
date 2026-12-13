/**
 * Personal access tokens (PATs), db/0322 — hard cut from `rout_sk_`.
 *
 * Format: `rout_pat_<keyId>_<secret>_<checksum>`
 *   keyId    16 hex chars (64-bit), public, stored in the clear and shown
 *            in the UI as `rout_pat_<keyId>`. It carries zero secret bits:
 *            the old `rout_sk_` prefix leaked the first 32 bits of the
 *            secret itself (`key.slice(0, 16)`).
 *   secret   32 random bytes, hex. Only its SHA-256 hash is stored.
 *   checksum CRC32 (IEEE) of `rout_pat_<keyId>_<secret>`, 8 hex chars, so
 *            a typo'd or truncated token is rejected before any DB lookup
 *            and secret scanners can validate the shape offline.
 *
 * Expiry is mandatory: 30/60/90/180/365 days, default 90, never more than
 * a year (also a DB check). Legacy `rout_sk_` tokens are rejected here and
 * revoked in the migration; there were no users of the old format.
 */

export const PAT_PREFIX = "rout_pat_";
export const PAT_EXPIRY_DAYS = [30, 60, 90, 180, 365] as const;
export const PAT_DEFAULT_EXPIRY_DAYS = 90;
export const PAT_ROTATION_OVERLAP_DAYS = [0, 1, 7, 14, 30] as const;
export const PAT_DEFAULT_OVERLAP_DAYS = 7;

const PAT_RE = /^rout_pat_([0-9a-f]{16})_([0-9a-f]{64})_([0-9a-f]{8})$/;

/* CRC32 (IEEE 802.3, reflected) — checksum only, never a security control. */
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

export function crc32Hex(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let crc = 0xffffffff;
  for (const b of bytes) crc = CRC_TABLE[(crc ^ b) & 0xff]! ^ (crc >>> 8);
  return ((crc ^ 0xffffffff) >>> 0).toString(16).padStart(8, "0");
}

const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

export interface NewPat {
  /** Full token, shown exactly once. */
  key: string;
  /** Public identifier, safe to store/show: `rout_pat_<keyId>`. */
  prefix: string;
  keyId: string;
  /** SHA-256 hex of the secret part; the only secret-derived value stored. */
  secretHash: string;
}

export async function newApiKey(): Promise<NewPat> {
  const keyId = hex(crypto.getRandomValues(new Uint8Array(8)));
  const secret = hex(crypto.getRandomValues(new Uint8Array(32)));
  const body = `${PAT_PREFIX}${keyId}_${secret}`;
  return {
    key: `${body}_${crc32Hex(body)}`,
    prefix: `${PAT_PREFIX}${keyId}`,
    keyId,
    secretHash: await hashApiKey(secret),
  };
}

/** SHA-256 hex of a PAT secret part (not of the full token). */
export async function hashApiKey(secret: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  return hex(new Uint8Array(digest));
}

export interface ParsedPat {
  keyId: string;
  secret: string;
}

/**
 * Parse + checksum-verify a presented token. Returns null for anything
 * else, including legacy `rout_sk_` tokens (hard cut, db/0322).
 */
export function parseApiKey(token: string): ParsedPat | null {
  const m = PAT_RE.exec(token.trim());
  if (!m) return null;
  const [, keyId, secret, checksum] = m as unknown as [string, string, string, string];
  if (crc32Hex(`${PAT_PREFIX}${keyId}_${secret}`) !== checksum) return null;
  return { keyId, secret };
}

export function isPat(token: string): boolean {
  return token.startsWith(PAT_PREFIX);
}

/** Expiry instant for a chosen lifetime; throws outside the allowed set. */
export function patExpiresAt(expiryDays: number, now = new Date()): Date {
  if (!(PAT_EXPIRY_DAYS as readonly number[]).includes(expiryDays)) {
    throw new Error(`expiryDays must be one of ${PAT_EXPIRY_DAYS.join("/")}`);
  }
  return new Date(now.getTime() + expiryDays * 86_400_000);
}
