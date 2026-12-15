/**
 * Field sealing under a per-user DEK (CEILING-4).
 *
 * Stored form: `zk1.<b64url(nonce12)>.<b64url(AES-256-GCM ct)>`
 * AAD binds user, field and format version, so a ciphertext copied to
 * another user or field does not open even with the right DEK. The DEK
 * itself only ever exists wrapped (OpenBao Transit, per-user key) at
 * rest; callers wipe it after use.
 */
import { FIELD_RE, ZkUnavailableError, isUserId } from "./port";

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

const b64url = (bytes: Uint8Array) => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
};
const unb64url = (s: string) => {
  if (!/^[A-Za-z0-9_-]+$/.test(s)) throw new ZkUnavailableError();
  const padded = s.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  try {
    return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  } catch {
    throw new ZkUnavailableError();
  }
};

export const SEALED_PREFIX = "zk1.";
const SEALED_RE = /^zk1\.[A-Za-z0-9_-]{16,8192}\.[A-Za-z0-9_-]{16,65536}$/;

export function isSealedField(value: string): boolean {
  return SEALED_RE.test(value);
}

function aad(userId: string, field: string): Uint8Array {
  if (!isUserId(userId) || !FIELD_RE.test(field)) throw new ZkUnavailableError();
  return enc.encode(`rout-zkdb-field-v1|${userId}|${field}`);
}

async function dekKey(dek: Uint8Array): Promise<CryptoKey> {
  if (dek.length !== 32) throw new ZkUnavailableError();
  return crypto.subtle.importKey("raw", dek as BufferSource, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function sealField(
  dek: Uint8Array,
  userId: string,
  field: string,
  plaintext: string,
): Promise<string> {
  if (plaintext.length > 32768) throw new ZkUnavailableError();
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad(userId, field) as BufferSource },
    await dekKey(dek),
    enc.encode(plaintext) as BufferSource,
  );
  return `${SEALED_PREFIX}${b64url(nonce)}.${b64url(new Uint8Array(ct))}`;
}

export async function openField(
  dek: Uint8Array,
  userId: string,
  field: string,
  sealed: string,
): Promise<string> {
  if (!isSealedField(sealed)) throw new ZkUnavailableError();
  const parts = sealed.slice(SEALED_PREFIX.length).split(".");
  if (parts.length !== 2) throw new ZkUnavailableError();
  const nonce = unb64url(parts[0]!);
  if (nonce.length !== 12) throw new ZkUnavailableError();
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad(userId, field) as BufferSource },
      await dekKey(dek),
      unb64url(parts[1]!) as BufferSource,
    );
    return dec.decode(pt);
  } catch {
    // Wrong DEK (e.g. after crypto-shredding), wrong user/field, tampered
    // ciphertext: one indistinguishable refusal, no oracle.
    throw new ZkUnavailableError();
  }
}
