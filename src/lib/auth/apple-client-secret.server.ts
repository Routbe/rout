/**
 * Sign in with Apple client secret, minted from the .p8 key.
 *
 * Apple's OAuth client secret is not a static string: it is an ES256
 * JWT the developer signs with the Sign-in-with-Apple private key
 * (.p8, PKCS#8 EC P-256), valid at most 6 months. Holding a pre-minted
 * JWT in APPLE_CLIENT_SECRET therefore guarantees a silent expiry
 * cliff. When the .p8 triple is provisioned, this module mints the
 * JWT itself:
 *
 *   APPLE_SIGNIN_TEAM_ID          Apple Developer Team ID (iss)
 *   APPLE_SIGNIN_KEY_ID           Key ID of the .p8 (kid header)
 *   APPLE_SIGNIN_PRIVATE_KEY_P8   the .p8 contents (PEM, \n escapes ok)
 *   APPLE_CLIENT_ID               Services ID (sub) — existing name
 *
 * Header { alg: "ES256", kid }, claims iss=team, sub=Services ID,
 * aud=https://appleid.apple.com, iat=now, exp=iat+150 days (inside
 * Apple's 15,777,000 s cap with margin). The JWT is cached in-process
 * and re-minted a day before expiry; every cold start mints fresh, so
 * no calendar reminder can be missed.
 *
 * Rotation is additive by construction: minting a new JWT never
 * invalidates older ones, and a new .p8 can be deployed (new triple)
 * while JWTs from the old key keep working until that key is revoked
 * in the Apple Developer portal — revoke only after sign-in proof on
 * the new key. That revoke is also the step that untaints a .p8 that
 * was ever exposed; re-minting from the same key does not.
 *
 * Fallback: without the triple, the static APPLE_CLIENT_SECRET is used
 * exactly as before, so provisioning is a pure addition. A malformed
 * .p8 fails closed to the fallback and logs the shape error (never
 * key material).
 */
import { createPrivateKey, sign } from "node:crypto";

export const APPLE_AUDIENCE = "https://appleid.apple.com";
/** 150 days: comfortably inside Apple's 6-month (15,777,000 s) cap. */
export const APPLE_JWT_TTL_SEC = 150 * 24 * 60 * 60;
/** Re-mint when less than a day of validity remains. */
const REMINT_MARGIN_SEC = 24 * 60 * 60;

export interface AppleMintConfig {
  teamId: string;
  keyId: string;
  privateKeyPem: string;
  clientId: string;
}

const b64url = (value: string | Buffer): string =>
  Buffer.from(value).toString("base64url");

/** Accepts a PEM with real newlines or the \n-escaped env form. */
export function normalizeP8Pem(raw: string): string {
  const unescaped = raw.includes("\\n") ? raw.replaceAll("\\n", "\n") : raw;
  return unescaped.trim() + "\n";
}

/**
 * Mints one client-secret JWT. Throws on a malformed key or config —
 * callers that want the static fallback use resolveAppleClientSecret.
 */
export function mintAppleClientSecret(config: AppleMintConfig, nowSec: number): string {
  const { teamId, keyId, clientId } = config;
  if (!/^[A-Z0-9]{10}$/.test(teamId)) throw new Error("apple_team_id_shape");
  if (!/^[A-Z0-9]{10}$/.test(keyId)) throw new Error("apple_key_id_shape");
  if (!clientId) throw new Error("apple_client_id_missing");
  const key = createPrivateKey(normalizeP8Pem(config.privateKeyPem));
  if (key.asymmetricKeyType !== "ec") throw new Error("apple_key_not_ec");
  const header = b64url(JSON.stringify({ alg: "ES256", kid: keyId, typ: "JWT" }));
  const claims = b64url(
    JSON.stringify({
      iss: teamId,
      iat: nowSec,
      exp: nowSec + APPLE_JWT_TTL_SEC,
      aud: APPLE_AUDIENCE,
      sub: clientId,
    }),
  );
  const signingInput = `${header}.${claims}`;
  // JWS ES256 wants the raw r||s form, not ASN.1 DER.
  const signature = sign("sha256", Buffer.from(signingInput), {
    key,
    dsaEncoding: "ieee-p1363",
  });
  return `${signingInput}.${b64url(signature)}`;
}

let cached: { jwt: string; exp: number; fingerprint: string } | null = null;

/**
 * The client secret to hand Better Auth: minted from the .p8 triple
 * when provisioned, else the static APPLE_CLIENT_SECRET, else null
 * (provider stays unconfigured, as today).
 */
export function resolveAppleClientSecret(
  env: Record<string, string | undefined> = process.env,
  nowSec: number = Math.floor(Date.now() / 1000),
): string | null {
  const teamId = env["APPLE_SIGNIN_TEAM_ID"]?.trim();
  const keyId = env["APPLE_SIGNIN_KEY_ID"]?.trim();
  const privateKeyPem = env["APPLE_SIGNIN_PRIVATE_KEY_P8"]?.trim();
  const clientId = env["APPLE_CLIENT_ID"]?.trim();
  if (teamId && keyId && privateKeyPem && clientId) {
    // Cache per config so a rotated triple re-mints immediately.
    const fingerprint = `${teamId}:${keyId}:${clientId}:${privateKeyPem.length}`;
    if (cached && cached.fingerprint === fingerprint && cached.exp - REMINT_MARGIN_SEC > nowSec) {
      return cached.jwt;
    }
    try {
      const jwt = mintAppleClientSecret({ teamId, keyId, privateKeyPem, clientId }, nowSec);
      cached = { jwt, exp: nowSec + APPLE_JWT_TTL_SEC, fingerprint };
      return jwt;
    } catch (err) {
      console.error(
        "[apple] .p8 minting failed, falling back to APPLE_CLIENT_SECRET:",
        err instanceof Error ? err.message : "unknown",
      );
    }
  }
  return env["APPLE_CLIENT_SECRET"]?.trim() || null;
}
