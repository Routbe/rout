import { createHmac, timingSafeEqual } from "crypto";

/** Incoming webhooks older or newer than this (seconds) are refused as replays. */
export const WEBHOOK_TOLERANCE_SEC = 300;

export function withinReplayWindow(timestampSec: number, nowMs: number = Date.now()): boolean {
  if (!Number.isFinite(timestampSec) || timestampSec <= 0) return false;
  return Math.abs(nowMs / 1000 - timestampSec) <= WEBHOOK_TOLERANCE_SEC;
}

/**
 * Stripe-Signature check: valid v1 HMAC of `t.body` AND t within the
 * replay window. Accepts the dual-secret candidate list
 * [CURRENT, PREVIOUS] (dual-secret.ts) so a webhook-secret roll with
 * delayed expiry verifies under either secret during the overlap;
 * every candidate is tried, so timing does not reveal which matched.
 */
export function verifyStripeSignature(
  body: string,
  header: string,
  secret: string | string[],
  nowMs: number = Date.now(),
): boolean {
  const parts = header.split(",").map((p) => p.trim().split("="));
  const t = parts.find(([k]) => k === "t")?.[1];
  const sigs = parts.filter(([k]) => k === "v1").map(([, ...v]) => v.join("="));
  if (!t || sigs.length === 0) return false;
  let valid = false;
  for (const candidate of Array.isArray(secret) ? secret : [secret]) {
    const digest = Buffer.from(createHmac("sha256", candidate).update(`${t}.${body}`).digest("hex"), "hex");
    for (const s of sigs) {
      const left = Buffer.from(s, "hex");
      if (left.length === digest.length && timingSafeEqual(left, digest)) valid = true;
    }
  }
  return valid && withinReplayWindow(Number(t), nowMs);
}
