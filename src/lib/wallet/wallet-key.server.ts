/**
 * Sovereign Key material (server-only), dual-verify across two secret versions.
 *
 *  v1  `WALLET_ID_SECRET`    — verify/lookup of already-issued passes only.
 *  v2  `WALLET_ID_SECRET_V2` — every new or reissued pass once it is configured.
 *
 * Everything is HMAC(secret) over the account id with a versioned label, so the
 * key's serial and token can neither be computed from, nor linked to, the
 * member's root or alias card numbers, and a v1 artefact can never be
 * relabelled as v2 (or the reverse): version is bound into the card serial
 * (`key_`/`key2_`), the NFC token (`rk1.`/`rk2.`), the TOTP QR prefix
 * (`rout:wk:`/`rout:wk2:`), every HMAC label and the single-use nonce.
 *
 * Until the v2 secret is provisioned, issuance stays v1 so deploying this code
 * alone changes nothing. A v2 secret that is present but weak, or equal to v1,
 * fails closed: no key pass is issued at all rather than silently minting v1
 * or a theatre rotation under the same secret. Without a strong secret there
 * is no key pass at all.
 */
import { KEY_TOTP_DIGITS, KEY_TOTP_PERIOD_MS, type WalletKeyPayload } from "./wallet-key";
import { generationLabel } from "./card-lifecycle";

const enc = new TextEncoder();

export type WalletKeyVersion = 1 | 2;
export type WalletKeySecrets = { v1?: string; v2?: string };

/** The two versioned secrets from the environment; values never leave the server. */
export function walletKeySecrets(env: Record<string, string | undefined>): WalletKeySecrets {
  return { v1: env["WALLET_ID_SECRET"], v2: env["WALLET_ID_SECRET_V2"] };
}

const strong = (secret: string | undefined): secret is string => !!secret && secret.length >= 32;

/** v2 counts as configured only when present, strong and distinct from v1. */
function v2Usable(secrets: WalletKeySecrets): boolean {
  return strong(secrets.v2) && secrets.v2 !== secrets.v1;
}

/**
 * Whether a new/reissued key pass may be minted: v2 when configured, v1 only
 * while v2 is entirely absent. A present-but-unusable v2 refuses issuance.
 */
export function walletKeyIssuanceReady(secrets: WalletKeySecrets): boolean {
  if (secrets.v2 !== undefined && secrets.v2 !== "") return v2Usable(secrets);
  return strong(secrets.v1);
}

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function mac(secret: string, label: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(label)));
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

const serialOf = (version: WalletKeyVersion, keyId: string) => `${version === 2 ? "key2" : "key"}_${keyId}`;

async function keyIdFor(accountId: string, secret: string, version: WalletKeyVersion, generation: number): Promise<string> {
  return hex(await mac(secret, `rout-key:v${version}:id:${accountId}${generationLabel(generation)}`)).slice(0, 16);
}

/** Builds the key for one account; `now` makes every issue/sync carry a fresh token. */
export async function walletKeyPayload(accountId: string, secrets: WalletKeySecrets, now = Date.now(), generation = 0): Promise<WalletKeyPayload | null> {
  if (!accountId || !walletKeyIssuanceReady(secrets)) return null;
  const version: WalletKeyVersion = v2Usable(secrets) ? 2 : 1;
  const secret = (version === 2 ? secrets.v2 : secrets.v1)!;
  // A replaced card gets a new key id; generation 0 keeps the original key.
  const id = await keyIdFor(accountId, secret, version, generation);
  const issued = Math.floor(now / 1000).toString(36);
  const sig = b64url(await mac(secret, `rout-key:v${version}:tap:${id}:${issued}`)).slice(0, 27);
  const totp = { keyId: id, secretHex: await keyTotpSecret(id, secret, version) };
  return { version, serial: serialOf(version, id), token: `rk${version}.${id}.${issued}.${sig}`, label: id.slice(-4).toUpperCase(), totp };
}

/**
 * Every serial this member's key may be known under, issuance version first:
 * the v2 serial plus the already-issued v1 serial while both secrets exist.
 * Freeze/block/replace and status lookup must cover both, or a pass saved
 * before the rotation would keep verifying after the member froze their card.
 */
export async function walletKeySerials(accountId: string, secrets: WalletKeySecrets, generation = 0): Promise<string[]> {
  if (!accountId) return [];
  const serials: string[] = [];
  if (v2Usable(secrets)) serials.push(serialOf(2, await keyIdFor(accountId, secrets.v2!, 2, generation)));
  if (strong(secrets.v1)) serials.push(serialOf(1, await keyIdFor(accountId, secrets.v1, 1, generation)));
  return [...new Set(serials)];
}

/** Per-key TOTP secret (20 bytes, Base16) for Google's rotating QR; derivable from the key id only server-side. */
async function keyTotpSecret(keyId: string, secret: string, version: WalletKeyVersion): Promise<string> {
  return hex(await mac(secret, `rout-key:v${version}:totp:${keyId}`)).slice(0, 40);
}

/** RFC 6238 TOTP (HMAC-SHA1, big-endian step counter), as Google Wallet computes it. */
export async function totpAt(secretHex: string, step: number, digits = KEY_TOTP_DIGITS): Promise<string> {
  const keyBytes = new Uint8Array((secretHex.match(/../g) ?? []).map((h) => parseInt(h, 16)));
  const counter = new Uint8Array(8);
  let n = step;
  for (let i = 7; i >= 0; i--) { counter[i] = n & 0xff; n = Math.floor(n / 256); }
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
  const o = h[h.length - 1]! & 0x0f;
  const bin = ((h[o]! & 0x7f) << 24) | (h[o + 1]! << 16) | (h[o + 2]! << 8) | h[o + 3]!;
  return String(bin % 10 ** digits).padStart(digits, "0");
}

function sameText(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * Checks a scanned `rout:wk:<key id>:<digits>` (v1, already issued) or
 * `rout:wk2:…` (v2) code: the current or the previous 60 s step (clock drift).
 * Each version verifies only under its own secret. Single use is enforced by
 * the caller via the step and the version-bound nonce.
 */
export async function verifyWalletKeyQr(payload: string, secrets: WalletKeySecrets, now = Date.now()): Promise<{ ok: true; keyId: string; step: number; version: WalletKeyVersion; serial: string } | { ok: false }> {
  const m = new RegExp(`^rout:wk(2)?:([0-9a-f]{16}):([0-9]{${KEY_TOTP_DIGITS}})$`).exec(payload.trim());
  if (!m) return { ok: false };
  const version: WalletKeyVersion = m[1] ? 2 : 1;
  const secret = version === 2 ? secrets.v2 : secrets.v1;
  if (!strong(secret) || (version === 2 && !v2Usable(secrets))) return { ok: false };
  const keyId = m[2]!;
  const secretHex = await keyTotpSecret(keyId, secret, version);
  const current = Math.floor(now / KEY_TOTP_PERIOD_MS);
  for (const step of [current, current - 1]) {
    if (sameText(await totpAt(secretHex, step), m[3]!)) return { ok: true, keyId, step, version, serial: serialOf(version, keyId) };
  }
  return { ok: false };
}

/** Single-use marker for one key + step, in the used-nonce format (22 base64url chars). Version-bound. */
export async function walletKeyQrNonce(keyId: string, step: number, version: WalletKeyVersion = 1): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(`rout-key:v${version}:qr-used:${keyId}:${step}`)));
  return b64url(digest).slice(0, 22);
}

/** Constant-time check of a token presented by a reader (for the future reader endpoint). */
export async function verifyWalletKeyToken(token: string, secrets: WalletKeySecrets): Promise<{ ok: true; keyId: string; issuedAt: number; version: WalletKeyVersion; serial: string } | { ok: false }> {
  const m = /^rk(1|2)\.([0-9a-f]{16})\.([0-9a-z]{1,10})\.([A-Za-z0-9_-]{27})$/.exec(token);
  if (!m) return { ok: false };
  const version: WalletKeyVersion = m[1] === "2" ? 2 : 1;
  const secret = version === 2 ? secrets.v2 : secrets.v1;
  if (!strong(secret) || (version === 2 && !v2Usable(secrets))) return { ok: false };
  const expected = b64url(await mac(secret, `rout-key:v${version}:tap:${m[2]}:${m[3]}`)).slice(0, 27);
  return sameText(expected, m[4]!) ? { ok: true, keyId: m[2]!, issuedAt: parseInt(m[3]!, 36) * 1000, version, serial: serialOf(version, m[2]!) } : { ok: false };
}
