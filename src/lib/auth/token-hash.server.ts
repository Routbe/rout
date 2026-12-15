/**
 * Opaque one-time tokens (sessions, merge links, e-mail safety links).
 * Only the SHA-256 digest of a token is ever stored. ROUT has no passwords.
 * Minting and hashing run in the Rust/WASM crypto engine
 * (rout-crypto-core token_mint); entropy is host-supplied.
 */
import { cryptoCall, engineEntropy, textField } from "@/lib/crypto-core/engine";

/** Opaque, URL-safe secret used for sessions and one-time tokens. */
export function generateToken(bytes = 32): string {
  const entropy = engineEntropy(bytes);
  try {
    const r = cryptoCall(6, [entropy]);
    if (r.code !== 0) throw new Error("token_mint_failed");
    return textField(r.fields[0]!);
  } finally {
    entropy.fill(0);
  }
}

/** Only the SHA-256 digest of a token is ever stored in the database. */
export async function hashToken(token: string): Promise<string> {
  const r = cryptoCall(3, [token]);
  if (r.code !== 0) throw new Error("token_hash_failed");
  return textField(r.fields[0]!);
}
