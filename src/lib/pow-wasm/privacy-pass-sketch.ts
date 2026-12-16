/**
 * Privacy Pass (RFC 9576-9578) + zero-IP proof-of-work: sketch only.
 *
 * Status: NOT enabled, no issuer/attester keys, no redemption path.
 * docs/security/privacy-pass-adr.md records why: ROUT would be
 * attester, issuer and origin at once, which voids the unlinkability
 * RFC 9576 rests on. This module is the seam that ADR promised, made
 * concrete enough to test, so a future independent European
 * attester/issuer pair (or OpenBao/HSM blind-signing custody) slots
 * in without redesigning the bot check:
 *
 * - Envelope v3 sits next to the live v2 memory-hard PoW
 *   (src/lib/altcha.server.ts, wasm/rout-pow). A redeemed token maps
 *   to "tier waived"; it never bypasses the single-use burn store,
 *   whose signature column already stores an opaque single-use value.
 * - Zero-IP: unlike v2, the v3 challenge binds origin host, action
 *   class, tier and expiry only. No egress bucket, no address-derived
 *   field of any kind; an envelope carrying one is refused, so the
 *   zero-IP property (#112) cannot regress through this seam.
 * - Memory-hard PoW stays the fallback for clients without tokens,
 *   at the same tiers (host.ts POW_TIERS). Token redemption is an
 *   alternative to solving work, never a weaker gate: same TTL,
 *   same burn, same tier semantics.
 *
 * Everything here is pure parsing/validation. Cryptographic token
 * verification (VOPRF evaluation check / blind-RSA signature) is
 * deliberately absent: writing it before key custody exists would be
 * the security theatre the ADR refuses.
 */

/** Hard off. Flipping this needs the ADR revisit conditions, not a flag day. */
export const PRIVACY_PASS_ENABLED = false as const;

/** RFC 9578 token types. */
export const PRIVACY_PASS_TOKEN_TYPES = {
  /** VOPRF (P-384, SHA-384) issuance. */
  voprf: 0x0001,
  /** Blind RSA (2048-bit) issuance. */
  blindRsa: 0x0002,
} as const;

export type PrivacyPassTokenType =
  (typeof PRIVACY_PASS_TOKEN_TYPES)[keyof typeof PRIVACY_PASS_TOKEN_TYPES];

export interface BotCheckChallengeV3 {
  v: 3;
  algorithm: "PRIVACY-PASS";
  tokenType: PrivacyPassTokenType;
  /** Exact host the challenge was issued for (origin binding). */
  host: string;
  action: "auth" | "form";
  /** Tier a redemption waives; mirrors the PoW tiers in host.ts. */
  tier: 0 | 1 | 2;
  /** Unix seconds; same 300 s TTL as the v2 PoW challenge. */
  expires: number;
  /** base64url RFC 9577 TokenChallenge bytes (issuer name + redemption
   * context + origin info), constructed by the future issuer seam. */
  challenge: string;
}

const BASE64URL = /^[A-Za-z0-9_-]+$/;
const HOST = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;
/** Field names that would reintroduce an address-derived binding. */
const FORBIDDEN_FIELDS = [
  "ip",
  "bucket",
  "bucketHash",
  "bkt",
  "egress",
  "remoteAddress",
  "xForwardedFor",
  "clientIp",
] as const;

export type SketchVerdict =
  { ok: true; challenge: BotCheckChallengeV3 } | { ok: false; reason: string };

/** Validate a v3 envelope's shape and zero-IP binding. Pure, no crypto. */
export function validateChallengeV3(
  input: unknown,
  nowSeconds: number,
  // Test seam for the sketch logic only; production callers omit it
  // and get the hard-off constant. Enabling for real means changing
  // PRIVACY_PASS_ENABLED under the ADR conditions, not passing true.
  enabled: boolean = PRIVACY_PASS_ENABLED,
): SketchVerdict {
  if (!enabled) return { ok: false, reason: "privacy_pass_disabled" };
  if (typeof input !== "object" || input === null) {
    return { ok: false, reason: "envelope_not_object" };
  }
  const env = input as Record<string, unknown>;
  for (const field of FORBIDDEN_FIELDS) {
    if (field in env) return { ok: false, reason: `zero_ip_violation:${field}` };
  }
  if (env["v"] !== 3 || env["algorithm"] !== "PRIVACY-PASS") {
    return { ok: false, reason: "envelope_version" };
  }
  const tokenType = env["tokenType"];
  if (
    tokenType !== PRIVACY_PASS_TOKEN_TYPES.voprf &&
    tokenType !== PRIVACY_PASS_TOKEN_TYPES.blindRsa
  ) {
    return { ok: false, reason: "token_type_unknown" };
  }
  const host = env["host"];
  if (typeof host !== "string" || !HOST.test(host)) {
    return { ok: false, reason: "host_invalid" };
  }
  const action = env["action"];
  if (action !== "auth" && action !== "form") {
    return { ok: false, reason: "action_invalid" };
  }
  const tier = env["tier"];
  if (tier !== 0 && tier !== 1 && tier !== 2) {
    return { ok: false, reason: "tier_invalid" };
  }
  const expires = env["expires"];
  if (
    typeof expires !== "number" ||
    !Number.isInteger(expires) ||
    expires <= nowSeconds ||
    expires > nowSeconds + 300
  ) {
    return { ok: false, reason: "expires_outside_ttl" };
  }
  const challenge = env["challenge"];
  if (
    typeof challenge !== "string" ||
    challenge.length < 16 ||
    challenge.length > 512 ||
    !BASE64URL.test(challenge)
  ) {
    return { ok: false, reason: "challenge_invalid" };
  }
  return {
    ok: true,
    challenge: {
      v: 3,
      algorithm: "PRIVACY-PASS",
      tokenType,
      host,
      action,
      tier,
      expires,
      challenge,
    },
  };
}

/**
 * Parse an RFC 9577 redemption header:
 *   Authorization: PrivateToken token="<base64url>", challenge="<base64url>"
 * Shape only; the token bytes are opaque here and must still pass
 * issuer verification plus the single-use burn before any tier is
 * waived. Returns null on any deviation (fail closed, no partials).
 */
export function parsePrivateTokenHeader(
  header: string | null,
  enabled: boolean = PRIVACY_PASS_ENABLED,
): { token: string; challenge: string } | null {
  if (!enabled || !header) return null;
  const match = /^PrivateToken token="([A-Za-z0-9_-]+)", challenge="([A-Za-z0-9_-]+)"$/.exec(
    header.trim(),
  );
  if (!match) return null;
  const [, token, challenge] = match;
  if (!token || !challenge || token.length < 32 || token.length > 1024) {
    return null;
  }
  return { token, challenge };
}
