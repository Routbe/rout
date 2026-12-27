/**
 * Internal admin mail relay — typed, HMAC-signed, fail-closed.
 *
 * Why: rout-admin must hold zero mail-provider credentials (ADR-4). The
 * shared old BREVO_API_KEY and the broad Infomaniak SMTP passwords can
 * only leave the admin bundle when admin mail has another route. That
 * route is this relay: the admin app (MAIL_TRANSPORT=internal-relay)
 * POSTs a typed message to the public app over the internal-only
 * `mail-relay` Docker network; the public app — which already holds the
 * provider credential — sends it through the normal sendMail pipeline
 * (same header policy, same sender rules, no List-* ever).
 *
 * Security contract:
 *   - Typed messages only. The caller never sets From, headers or a
 *     provider payload; category must be a known EmailCategory and the
 *     sender is derived server-side exactly as for local mail.
 *   - Every request is HMAC-SHA256 signed over
 *     `v1.<timestamp>.<nonce>.<sha256(body)>` with
 *     ROUT_MAIL_RELAY_SECRET (current signs, _PREVIOUS verifies only —
 *     the dual-secret convention in src/lib/dual-secret.ts).
 *   - Timestamp window 120s + single-use nonce (in-memory replay cache;
 *     the relay is a single public-app process on v9, and a restart
 *     only reopens a 120s window — stated, not hidden).
 *   - The endpoint path lives under /api/internal/, which Caddy already
 *     refuses from the internet (403 in the rout_proxy snippet), and the
 *     handler additionally refuses on the admin build. HMAC is the
 *     primary gate; network placement is defence in depth, not the gate.
 *   - No fallback: a relay failure is a failed send. Admin never falls
 *     back to Brevo/SMTP, because holding those credentials is exactly
 *     what this removes.
 *
 * This module is transport-agnostic and unit-tested with synthetic
 * secrets; the server handler is src/lib/mail-relay.server.ts.
 */

import { secretCandidates } from "@/lib/dual-secret";
import { EMAIL_CATEGORY_BASE, type EmailCategory } from "./template-ids";

export const MAIL_RELAY_PATH = "/api/internal/mail-relay";
export const MAIL_RELAY_SECRET_NAME = "ROUT_MAIL_RELAY_SECRET";
export const MAIL_RELAY_MIN_SECRET_LENGTH = 32;
export const MAIL_RELAY_MAX_BODY_BYTES = 512 * 1024;
export const MAIL_RELAY_TIMESTAMP_WINDOW_SEC = 120;

type Env = Record<string, string | undefined>;

export interface MailRelayMessage {
  to: string;
  subject?: string;
  html?: string;
  text?: string;
  category?: EmailCategory;
  language?: string;
  replyTo?: { email: string; name?: string };
  tags?: string[];
  attachments?: { name: string; contentBase64: string }[];
  notificationUserId?: string;
  correlationId: string;
}

const CATEGORIES = new Set(Object.keys(EMAIL_CATEGORY_BASE));
const EMAIL_RE = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function boundedString(v: unknown, max: number): string | undefined | null {
  if (v === undefined) return undefined;
  if (typeof v !== "string" || v.length > max) return null;
  return v;
}

/**
 * Strict payload validation. Unknown fields are refused, not ignored:
 * a caller smuggling `from`/`headers`/`templateId` must fail loudly
 * instead of being silently dropped into a different message than sent.
 */
export function validateMailRelayMessage(raw: unknown): MailRelayMessage | null {
  if (!isRecord(raw)) return null;
  const allowed = new Set([
    "to", "subject", "html", "text", "category", "language",
    "replyTo", "tags", "attachments", "notificationUserId", "correlationId",
  ]);
  for (const key of Object.keys(raw)) if (!allowed.has(key)) return null;

  const to = boundedString(raw["to"], 320);
  if (!to || !EMAIL_RE.test(to)) return null;
  const subject = boundedString(raw["subject"], 300);
  const html = boundedString(raw["html"], MAIL_RELAY_MAX_BODY_BYTES);
  const text = boundedString(raw["text"], MAIL_RELAY_MAX_BODY_BYTES);
  if (subject === null || html === null || text === null) return null;
  if (!html && !text) return null;
  const correlationId = boundedString(raw["correlationId"], 128);
  if (!correlationId || !/^[A-Za-z0-9_-]+$/.test(correlationId)) return null;

  let category: EmailCategory | undefined;
  if (raw["category"] !== undefined) {
    if (typeof raw["category"] !== "string" || !CATEGORIES.has(raw["category"])) return null;
    category = raw["category"] as EmailCategory;
  }
  const language = boundedString(raw["language"], 16);
  if (language === null) return null;
  const notificationUserId = boundedString(raw["notificationUserId"], 128);
  if (notificationUserId === null) return null;

  let replyTo: MailRelayMessage["replyTo"];
  if (raw["replyTo"] !== undefined) {
    if (!isRecord(raw["replyTo"])) return null;
    const email = boundedString(raw["replyTo"]["email"], 320);
    const name = boundedString(raw["replyTo"]["name"], 120);
    if (!email || !EMAIL_RE.test(email) || name === null) return null;
    replyTo = { email, ...(name ? { name } : {}) };
  }

  let tags: string[] | undefined;
  if (raw["tags"] !== undefined) {
    if (!Array.isArray(raw["tags"]) || raw["tags"].length > 16) return null;
    tags = [];
    for (const t of raw["tags"]) {
      if (typeof t !== "string" || t.length > 64 || /[\s<>]/.test(t)) return null;
      tags.push(t);
    }
  }

  let attachments: MailRelayMessage["attachments"];
  if (raw["attachments"] !== undefined) {
    if (!Array.isArray(raw["attachments"]) || raw["attachments"].length > 4) return null;
    attachments = [];
    let total = 0;
    for (const a of raw["attachments"]) {
      if (!isRecord(a)) return null;
      const name = boundedString(a["name"], 200);
      const contentBase64 = boundedString(a["contentBase64"], MAIL_RELAY_MAX_BODY_BYTES);
      if (!name || !contentBase64 || !/^[A-Za-z0-9+/=]+$/.test(contentBase64)) return null;
      total += contentBase64.length;
      if (total > MAIL_RELAY_MAX_BODY_BYTES) return null;
      attachments.push({ name, contentBase64 });
    }
  }

  return {
    to,
    correlationId,
    ...(subject ? { subject } : {}),
    ...(html ? { html } : {}),
    ...(text ? { text } : {}),
    ...(category ? { category } : {}),
    ...(language ? { language } : {}),
    ...(replyTo ? { replyTo } : {}),
    ...(tags ? { tags } : {}),
    ...(attachments ? { attachments } : {}),
    ...(notificationUserId ? { notificationUserId } : {}),
  };
}

/**
 * The relay URL is pinned to the internal topology: plain HTTP is only
 * acceptable because the hop never leaves the internal Docker network,
 * and only to the exact service name + port + path. A public URL here
 * would turn the admin app into a signed-mail oracle for the internet,
 * so anything else refuses.
 */
export function resolveMailRelayUrl(env: Env): string | null {
  const raw = env["ROUT_MAIL_RELAY_URL"]?.trim();
  if (!raw) return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== "http:") return null;
  if (url.hostname !== "rout" && url.hostname !== "rout-relay") return null;
  if (url.port !== "3000") return null;
  if (url.pathname !== MAIL_RELAY_PATH) return null;
  if (url.username || url.password || url.search || url.hash) return null;
  return url.toString();
}

export function mailRelaySecret(env: Env): string | null {
  const secret = env[MAIL_RELAY_SECRET_NAME]?.trim();
  return secret && secret.length >= MAIL_RELAY_MIN_SECRET_LENGTH ? secret : null;
}

const enc = new TextEncoder();

function b64u(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmac(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message))));
}

/** Constant-time compare for equal-length strings; length is not secret. */
function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export interface MailRelaySignature {
  timestamp: string;
  nonce: string;
  signature: string;
}

export async function signMailRelayRequest(
  secret: string,
  body: string,
  nowSec: number,
  nonce: string,
): Promise<MailRelaySignature> {
  const timestamp = String(nowSec);
  const signature = await hmac(secret, `v1.${timestamp}.${nonce}.${await sha256Hex(body)}`);
  return { timestamp, nonce, signature };
}

/** Single-use nonce cache with TTL = timestamp window. */
export class MailRelayNonceCache {
  private seen = new Map<string, number>();
  constructor(private readonly windowSec = MAIL_RELAY_TIMESTAMP_WINDOW_SEC) {}
  /** Returns true when the nonce is fresh (and records it). */
  claim(nonce: string, nowSec: number): boolean {
    for (const [n, at] of this.seen) if (nowSec - at > this.windowSec) this.seen.delete(n);
    if (this.seen.has(nonce)) return false;
    if (this.seen.size > 4096) return false;
    this.seen.set(nonce, nowSec);
    return true;
  }
}

export type MailRelayVerifyResult =
  | { ok: true }
  | { ok: false; reason: "unconfigured" | "bad_signature" | "stale_timestamp" | "replayed_nonce" };

/**
 * Verify a signed relay request against [CURRENT, PREVIOUS]. Every
 * candidate is checked even after a match, so timing does not reveal
 * which slot verified (dual-secret convention).
 */
export async function verifyMailRelayRequest(
  env: Env,
  body: string,
  sig: Partial<MailRelaySignature>,
  nowSec: number,
  nonces: MailRelayNonceCache,
): Promise<MailRelayVerifyResult> {
  const candidates = secretCandidates(MAIL_RELAY_SECRET_NAME, env).filter(
    (s) => s.length >= MAIL_RELAY_MIN_SECRET_LENGTH,
  );
  if (candidates.length === 0) return { ok: false, reason: "unconfigured" };
  const { timestamp, nonce, signature } = sig;
  if (!timestamp || !nonce || !signature) return { ok: false, reason: "bad_signature" };
  if (!/^\d{1,12}$/.test(timestamp) || !/^[A-Za-z0-9_-]{16,64}$/.test(nonce)) {
    return { ok: false, reason: "bad_signature" };
  }
  if (Math.abs(nowSec - Number(timestamp)) > MAIL_RELAY_TIMESTAMP_WINDOW_SEC) {
    return { ok: false, reason: "stale_timestamp" };
  }
  const bodyHash = await sha256Hex(body);
  let ok = false;
  for (const candidate of candidates) {
    const expected = await hmac(candidate, `v1.${timestamp}.${nonce}.${bodyHash}`);
    if (timingSafeEqual(expected, signature)) ok = true;
  }
  if (!ok) return { ok: false, reason: "bad_signature" };
  if (!nonces.claim(nonce, nowSec)) return { ok: false, reason: "replayed_nonce" };
  return { ok: true };
}

/** Client side (admin app): sign + POST, never fall back. */
export async function sendViaMailRelay(
  env: Env,
  message: MailRelayMessage,
  timeoutMs: number,
  fetchFn: typeof fetch = fetch,
): Promise<{ sent: boolean; error?: string }> {
  const url = resolveMailRelayUrl(env);
  const secret = mailRelaySecret(env);
  if (!url || !secret) return { sent: false, error: "Mail-relay is niet geconfigureerd; verzending geweigerd." };
  const body = JSON.stringify(message);
  if (enc.encode(body).length > MAIL_RELAY_MAX_BODY_BYTES) {
    return { sent: false, error: "Mail te groot voor de interne relay; verzending geweigerd." };
  }
  const nonceBytes = crypto.getRandomValues(new Uint8Array(18));
  const nonce = b64u(nonceBytes);
  const sig = await signMailRelayRequest(secret, body, Math.floor(Date.now() / 1000), nonce);
  try {
    const res = await fetchFn(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-rout-relay-timestamp": sig.timestamp,
        "x-rout-relay-nonce": sig.nonce,
        "x-rout-relay-signature": sig.signature,
      },
      body,
      signal: AbortSignal.timeout(Math.max(1, timeoutMs)),
    });
    if (res.ok) return { sent: true };
    return { sent: false, error: `Mail-relay weigerde de verzending (HTTP ${res.status}).` };
  } catch {
    return { sent: false, error: "Mail-relay onbereikbaar; verzending geweigerd (geen fallback)." };
  }
}
