/**
 * Stored form of a Better Auth session token (S2, session-binding audit).
 *
 * Better Auth hands the raw token to its database adapter and looks sessions
 * up by exact token equality, so without this layer `neon_auth.session.token`
 * IS the cookie value: a database read (backup, replica, injection elsewhere)
 * yields live sessions the moment the auth secret is also known, and
 * `listSessions` returns usable tokens to the browser. The adapter layer in
 * session-token-adapter.ts therefore only ever stores
 * `sha256:<base64url(SHA-256(raw token))>` and hashes every lookup the same
 * way. The prefix makes the stored form self-describing: a value that already
 * carries it (the token `listSessions` showed, handed back to revoke) is used
 * as-is, everything else is treated as a raw token and hashed. A raw token
 * can never collide with the stored form because Better Auth tokens are
 * 32 alphanumeric characters and never contain `:`.
 */

export const SESSION_TOKEN_HASH_PREFIX = "sha256:";
const STORED_RE = /^sha256:[A-Za-z0-9_-]{43}$/;

/** True when `value` is already in stored (hashed) form. */
export function isStoredSessionToken(value: unknown): value is string {
  return typeof value === "string" && STORED_RE.test(value);
}

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The stored form of a raw session token. Never store the raw token. */
export async function hashSessionToken(rawToken: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rawToken));
  return SESSION_TOKEN_HASH_PREFIX + base64Url(new Uint8Array(digest));
}

/**
 * Maps a token as Better Auth presents it to the value the database holds:
 * stored form passes through (revoke-by-listed-token), raw form is hashed.
 */
export async function storedSessionToken(presented: string): Promise<string> {
  return isStoredSessionToken(presented) ? presented : hashSessionToken(presented);
}

/** A fresh raw session token for rotation; same shape Better Auth mints. */
export function newRawSessionToken(): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  // Rejection sampling: 248 = 4 * 62 is the largest multiple of the
  // alphabet size that fits in a byte, so accepted bytes are unbiased.
  let token = "";
  while (token.length < 32) {
    for (const byte of crypto.getRandomValues(new Uint8Array(48))) {
      if (byte >= 248) continue;
      token += alphabet[byte % alphabet.length];
      if (token.length === 32) break;
    }
  }
  return token;
}
