/**
 * Immutable headers for non-personal Google Wallet artwork (logos).
 * Member-specific images must recheck publication on every request instead.
 */
export const WALLET_IMAGE_HEADERS = {
  "content-type": "image/png",
  "access-control-allow-origin": "*",
  "cache-control": "public, max-age=31536000, immutable",
  "x-content-type-options": "nosniff",
} as const;

export const WALLET_PROFILE_IMAGE_HEADERS = {
  ...WALLET_IMAGE_HEADERS,
  "cache-control": "private, no-store",
} as const;
