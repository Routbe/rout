/**
 * Blind indexes: equality lookup without plaintext PII (CEILING-4).
 *
 *   index = Argon2id( HMAC-SHA256_transit("rout-blind-index-v1|field|value"),
 *                     salt = SHA256("rout-blind-index-salt-v1|field|version")[0..16],
 *                     m=64 MiB, t=3, p=1, dkLen=32 )
 *
 * Why both layers:
 *   - The HMAC key lives only in OpenBao Transit (`rout-blind-index`), so
 *     a database leak alone gives no dictionary attack at all: the attacker
 *     cannot compute candidate indexes.
 *   - If that key ever leaks alongside the database, Argon2id makes each
 *     guess cost ~64 MiB / 3 passes instead of one HMAC.
 * Cost paid honestly: one Transit call + one Argon2id per lookup/write.
 * That is the price of lookup-without-plaintext; it is not free and this
 * module does not pretend otherwise.
 *
 * Equality leakage is inherent to blind indexes (same value -> same
 * index, so frequency is visible). Truncation was rejected: it trades
 * collisions (wrong-account lookups) for a marginal frequency blur.
 *
 * Normalization is per-field and explicit; unknown fields refuse, so a
 * new PII field cannot silently get a weak or wrong normalization.
 */
import { argon2idAsync } from "@noble/hashes/argon2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { FIELD_RE, ZkUnavailableError, type UserKeyTransitPort } from "./port";

const enc = new TextEncoder();

export const BLIND_INDEX_VERSION = 1;
/** OWASP first-choice Argon2id parameters (m=64 MiB, t=3, p=1). */
export const BLIND_INDEX_ARGON2 = { m: 65536, t: 3, p: 1, dkLen: 32 } as const;

type Normalizer = (value: string) => string;

const NORMALIZERS: Record<string, Normalizer> = {
  // Pragmatic e-mail normalization: trim + lowercase. Plus-addressing and
  // dots are NOT folded: folding would merge distinct accounts.
  email: (v) => v.trim().toLowerCase(),
  handle: (v) => v.trim().toLowerCase().replace(/^@/, ""),
  phone: (v) => v.replace(/[\s().-]/g, ""),
};

export function normalizeBlindValue(field: string, value: string): string {
  if (!FIELD_RE.test(field)) throw new ZkUnavailableError();
  const normalize = NORMALIZERS[field];
  if (!normalize) throw new ZkUnavailableError();
  const out = normalize(value.normalize("NFC"));
  if (!out || out.length > 320) throw new ZkUnavailableError();
  return out;
}

export async function blindIndex(
  transit: UserKeyTransitPort,
  field: string,
  value: string,
  version: number = BLIND_INDEX_VERSION,
): Promise<Uint8Array> {
  if (version !== BLIND_INDEX_VERSION) throw new ZkUnavailableError();
  const normalized = normalizeBlindValue(field, value);
  const hmac = await transit.blindIndexHmac(
    enc.encode(`rout-blind-index-v1|${field}|${normalized}`),
  );
  if (hmac.length !== 32) throw new ZkUnavailableError();
  try {
    const salt = sha256(enc.encode(`rout-blind-index-salt-v1|${field}|${version}`)).slice(0, 16);
    return await argon2idAsync(hmac, salt, { ...BLIND_INDEX_ARGON2 });
  } finally {
    hmac.fill(0);
  }
}
