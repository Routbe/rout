/**
 * OAuth/OIDC token lifetimes (M6). Access tokens default to 15 minutes; a
 * client may explicitly opt in to a longer lifetime in the console (up to
 * 24 hours), but ID tokens are always short: they are identity assertions,
 * not session credentials, and a verifier that only checks the signature
 * cannot see a later revocation.
 */
export const TOKEN_TTL_MIN = 300;
export const TOKEN_TTL_MAX = 86_400;
export const TOKEN_TTL_DEFAULT = 900;
export const ID_TOKEN_TTL_MAX = 900;

/** Clamps a stored/requested client TTL into the supported range. */
export function clampTokenTtl(value: number | null | undefined): number {
  if (!value || !Number.isFinite(value)) return TOKEN_TTL_DEFAULT;
  return Math.min(Math.max(Math.floor(value), TOKEN_TTL_MIN), TOKEN_TTL_MAX);
}

/** ID-token lifetime: never longer than the access token, never over 15 min. */
export function idTokenTtl(accessTtl: number): number {
  return Math.min(clampTokenTtl(accessTtl), ID_TOKEN_TTL_MAX);
}
