/**
 * Stored transit wrap format for the two key-ring tables (db/0330):
 *
 *   wrap = magic(4) || kekId(16) || keyVersion u32be || utf8("vault:vN:...")
 *
 * magic is "RVK2" (server-vault seed, vault_enclave.server_keys) or "RFK2"
 * (profile field key, vault_enclave.profile_field_keys). kekId is the
 * non-secret transit-key identifier from kek-provider.server.ts; the
 * keyVersion column copy must agree with the version inside the ciphertext
 * string, so a row cannot claim a newer rotation than it actually holds.
 * Legacy RVK1/RFK1 wraps stay exactly 80 bytes and are untouched.
 */
import { transitKeyVersion, KekProviderError } from "./transit-ciphertext";

export type TransitWrapMagic = "RVK2" | "RFK2";

const HEADER_BYTES = 4 + 16 + 4;
export const MAX_TRANSIT_WRAP_BYTES = 2048;

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

export function encodeTransitWrap(magic: TransitWrapMagic, kekId: Uint8Array, ciphertext: string): Uint8Array {
  const keyVersion = transitKeyVersion(ciphertext);
  if (kekId.length !== 16) throw new KekProviderError();
  const body = enc.encode(ciphertext);
  const out = new Uint8Array(HEADER_BYTES + body.length);
  out.set(enc.encode(magic), 0);
  out.set(kekId, 4);
  new DataView(out.buffer).setUint32(20, keyVersion, false);
  out.set(body, HEADER_BYTES);
  if (out.length > MAX_TRANSIT_WRAP_BYTES) throw new KekProviderError();
  return out;
}

export function isTransitWrap(blob: Uint8Array, magic: TransitWrapMagic): boolean {
  if (blob.length < HEADER_BYTES + 16 || blob.length > MAX_TRANSIT_WRAP_BYTES) return false;
  const expected = enc.encode(magic);
  for (let i = 0; i < 4; i++) if (blob[i] !== expected[i]) return false;
  return true;
}

export function decodeTransitWrap(
  blob: Uint8Array,
  magic: TransitWrapMagic,
): { kekId: Uint8Array; keyVersion: number; ciphertext: string } {
  if (!isTransitWrap(blob, magic)) throw new KekProviderError();
  const kekId = blob.slice(4, 20);
  const keyVersion = new DataView(blob.buffer, blob.byteOffset, blob.byteLength).getUint32(20, false);
  let ciphertext: string;
  try {
    ciphertext = dec.decode(blob.subarray(HEADER_BYTES));
  } catch {
    throw new KekProviderError();
  }
  if (transitKeyVersion(ciphertext) !== keyVersion) throw new KekProviderError();
  return { kekId, keyVersion, ciphertext };
}

export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return d === 0;
}
