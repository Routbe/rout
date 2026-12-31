import { sql } from "@/shared/platform/neon";
import { hitRateLimit, sha256Hex } from "@/shared/platform/rate-limit-db.server";
import {
  crockfordSupportedByProbeOutcome,
  formatLoginCode,
  LOGIN_CODE_ALPHABET,
  LOGIN_CODE_LENGTH,
  normalizeLoginCode,
} from "@/lib/login-code-format";

/**
 * 8-character Crockford Base32 code that redeems the same magic link
 * (db/72, shape widened by db/0338). 40 bits instead of the old
 * 6-digit ~19.9, shown as XXXX-XXXX in the mail's HTML, subject and
 * plain-text part. Typing it is also the cross-device proof: a
 * successful redeem mints the code-proof assertion the gateway
 * accepts in place of the ml_binding browser cookie.
 */

export const LOGIN_CODE_TTL_SEC = 15 * 60;

export function newLoginCode(): string {
  // 256 = 8 × 32, so masking each random byte to 5 bits is uniform —
  // no modulo bias, no rejection loop.
  const bytes = crypto.getRandomValues(new Uint8Array(LOGIN_CODE_LENGTH));
  return [...bytes].map((b) => LOGIN_CODE_ALPHABET[b & 31]).join("");
}

/** Legacy 6-digit code, only for a database that has not taken db/0338 yet. */
function newLegacyLoginCode(): string {
  // Rejection sampling: 2^32 is not a multiple of 10^6, so a plain
  // modulo would favour low codes.
  const limit = Math.floor(2 ** 32 / 1_000_000) * 1_000_000;
  const draw = new Uint32Array(1);
  do {
    crypto.getRandomValues(draw);
  } while (draw[0]! >= limit);
  return String(draw[0]! % 1_000_000).padStart(6, "0");
}

/**
 * Migration gate for db/0338. The code in this deploy issues
 * 8-character codes, but a database that has not applied 0338 yet
 * refuses that shape in `rout_stateless_otp_verify` — mailing one
 * anyway would hand the member a code that can never redeem, and
 * the health probe cannot catch it (it reports the code's schema
 * level, not the database's). So issuance asks the database itself,
 * with a side-effect-free probe (Crockford shape under a key that
 * cannot be a stored code's mailbox hash), cached for a minute.
 * Until 0338 lands, the legacy 6-digit shape — accepted by both the
 * old and the new function — keeps the code path working; the
 * moment the migration applies, issuance switches by itself.
 * Migration-before-code remains the rollout rule; this gate makes
 * breaking it degrade instead of silently killing cross-device
 * sign-in.
 */
let crockfordProbe: { at: number; supported: boolean } | null = null;
const CROCKFORD_PROBE_TTL_MS = 60_000;

async function crockfordCodeSupported(): Promise<boolean> {
  if (crockfordProbe && Date.now() - crockfordProbe.at < CROCKFORD_PROBE_TTL_MS) {
    return crockfordProbe.supported;
  }
  let supported = false;
  try {
    const probeKey = await sha256Hex("rout:login-code:0338-probe");
    const rows = (await sql`select * from public.rout_stateless_otp_verify('login_code', ${probeKey}, 'ABCD2345')`) as {
      outcome: string;
    }[];
    supported = crockfordSupportedByProbeOutcome(rows[0]?.outcome);
  } catch (err) {
    console.error("[login-code] 0338 probe failed, staying on legacy shape", (err as Error)?.message);
  }
  crockfordProbe = { at: Date.now(), supported };
  return supported;
}

const norm = (email: string) => email.trim().toLowerCase();

/**
 * Stores the code; returns its display form (XXXX-XXXX), or null when
 * storing failed (mail then carries only the link). The stored hash is
 * over the canonical 8 characters, never the display form.
 */
export async function issueLoginCode(email: string, link: string): Promise<string | null> {
  try {
    const code = (await crockfordCodeSupported()) ? newLoginCode() : newLegacyLoginCode();
    const e = await sha256Hex(norm(email));
    // 0232: replaces any earlier code for this address in one database step.
    await sql`select public.rout_stateless_otp_issue('login_code', ${e}, ${await sha256Hex(`${e}:${code}`)}, ${link}, ${LOGIN_CODE_TTL_SEC})`;
    // Sign-in codes never reach the logs, not even in preview.
    return formatLoginCode(code);
  } catch (err) {
    console.error("[login-code] issue failed", (err as Error)?.message);
    return null;
  }
}

/**
 * Single use: returns the magic link plus a token-bound code-proof
 * assertion when the code matches, else a reason. The assertion is
 * what lets the redemption POST through the browser-binding check on
 * a device that never requested the link.
 */
export async function redeemLoginCode(
  email: string,
  code: string,
): Promise<
  | { ok: true; link: string; proof: string }
  | { ok: false; reason: "invalid" | "rate_limited" | "unavailable" }
> {
  const clean = normalizeLoginCode(code);
  if (!clean || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(norm(email))) return { ok: false, reason: "invalid" };
  // The proof assertion is not optional decoration: on the
  // cross-device path it is the only thing that lets the redemption
  // POST past the browser-binding check. Resolve the secret BEFORE
  // the single-use code is consumed — returning ok with proof:null
  // burned the code and then stranded the member on a 403.
  const { resolveAuthSecret } = await import("@/lib/better-auth.server");
  const secret = resolveAuthSecret()?.secret;
  if (!secret) {
    console.error("[login-code] no auth secret resolved; refusing before consuming the code");
    return { ok: false, reason: "unavailable" };
  }
  // Same gate on the way in: an 8-character code against a pre-0338
  // database is refused by shape, not by mismatch. That must not
  // spend lockout budget or be reported as a wrong code.
  if (clean.length === LOGIN_CODE_LENGTH && !(await crockfordCodeSupported())) {
    console.error("[login-code] 8-character code presented before db/0338; refusing without penalty");
    return { ok: false, reason: "unavailable" };
  }
  const limit = await hitRateLimit("login-code", norm(email), { limit: 5, windowSec: 600 }, { failClosed: true });
  if (!limit.ok) return { ok: false, reason: "rate_limited" };
  const e = await sha256Hex(norm(email));
  // db/0335: per-mailbox hard budget across code re-issues. Reserve
  // before judging so parallel guesses cannot race the counter; the
  // 5th failure starts an exponential cooldown for the code path
  // (the magic link itself is unaffected). Subject is the mailbox
  // hash, never the address.
  const lockout = await import("@/lib/auth/lockout.server");
  const ctx = lockout.mailContext(e);
  const reserve = await lockout.reserveAttempt(ctx);
  if (!reserve.allowed) return { ok: false, reason: "rate_limited" };
  // 0232/0338: single use, and five wrong codes burn the code in the database itself.
  const rows = (await sql`select * from public.rout_stateless_otp_verify('login_code', ${e}, ${clean})`) as {
    outcome: string;
    payload: string | null;
  }[];
  const link = rows[0]?.outcome === "ok" ? rows[0].payload : null;
  if (link) await lockout.recordSuccess(ctx);
  else await lockout.recordFailure(ctx);
  if (!link) return { ok: false, reason: "invalid" };
  // Mint the proof only now: after the single-use redeem succeeded,
  // bound to exactly the token in the redeemed link. The stored
  // payload is a link this server issued, so a missing token is a
  // server fault, reported as unavailable — never an ok result the
  // client cannot actually redeem with.
  let token: string | null = null;
  try {
    token = new URL(link).searchParams.get("token");
  } catch {
    token = null;
  }
  if (!token) {
    console.error("[login-code] redeemed payload carries no token; cannot mint code proof");
    return { ok: false, reason: "unavailable" };
  }
  const { mintMlCodeProof } = await import("@/lib/auth/magic-link-binding.server");
  const proof = mintMlCodeProof(secret, token, Math.floor(Date.now() / 1000));
  return { ok: true, link, proof };
}
