/**
 * Server side of the internal admin mail relay (see
 * src/emails/mail-relay.ts for the contract).
 *
 * Runs only on the public build: the admin build refuses, so a relayed
 * message can never bounce admin -> admin, and the endpoint is useless
 * on the one host that must hold no provider credential. Caddy already
 * 403s /api/internal/* from the internet; HMAC + nonce + typed payload
 * are the real gate, network placement is defence in depth.
 *
 * Rate limit is an in-memory fixed window (single public-app process
 * on v9). It bounds a compromised admin app's blast radius to typed
 * ROUT mail at a bounded rate; it is not a distributed limiter and is
 * not presented as one.
 */
import {
  MAIL_RELAY_MAX_BODY_BYTES,
  MailRelayNonceCache,
  validateMailRelayMessage,
  verifyMailRelayRequest,
} from "@/emails/mail-relay";
import { appMode } from "./app-mode";

const nonces = new MailRelayNonceCache();
const RATE_LIMIT_PER_MINUTE = 120;
let windowStartSec = 0;
let windowCount = 0;

function rateLimited(nowSec: number): boolean {
  if (nowSec - windowStartSec >= 60) {
    windowStartSec = nowSec;
    windowCount = 0;
  }
  windowCount += 1;
  return windowCount > RATE_LIMIT_PER_MINUTE;
}

function json(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

export async function handleMailRelay(request: Request): Promise<Response> {
  if (request.method !== "POST") return json(405, { error: "method_not_allowed" });
  if (appMode() === "admin") return json(404, { error: "not_found" });

  const declared = Number(request.headers.get("content-length") ?? 0);
  if (declared > MAIL_RELAY_MAX_BODY_BYTES) return json(413, { error: "too_large" });
  const body = await request.text();
  if (new TextEncoder().encode(body).length > MAIL_RELAY_MAX_BODY_BYTES) {
    return json(413, { error: "too_large" });
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const verified = await verifyMailRelayRequest(
    process.env,
    body,
    {
      timestamp: request.headers.get("x-rout-relay-timestamp") ?? undefined,
      nonce: request.headers.get("x-rout-relay-nonce") ?? undefined,
      signature: request.headers.get("x-rout-relay-signature") ?? undefined,
    },
    nowSec,
    nonces,
  );
  if (!verified.ok) {
    // One opaque refusal for every auth failure; the reason stays in
    // the log class only, never in the response.
    console.error("[mail-relay] refused", { errorClass: verified.reason });
    return json(401, { error: "unauthorized" });
  }
  if (rateLimited(nowSec)) return json(429, { error: "rate_limited" });

  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return json(400, { error: "bad_request" });
  }
  const message = validateMailRelayMessage(parsed);
  if (!message) return json(400, { error: "bad_request" });

  const { sendMail } = await import("@/emails/send.server");
  const result = await sendMail({
    to: message.to,
    correlationId: message.correlationId,
    viaRelay: true,
    ...(message.subject ? { subject: message.subject } : {}),
    ...(message.html ? { html: message.html } : {}),
    ...(message.text ? { text: message.text } : {}),
    ...(message.category ? { category: message.category } : {}),
    ...(message.language ? { language: message.language } : {}),
    ...(message.replyTo ? { replyTo: message.replyTo } : {}),
    ...(message.tags ? { tags: message.tags } : {}),
    ...(message.attachments ? { attachments: message.attachments } : {}),
    ...(message.notificationUserId ? { notificationUserId: message.notificationUserId } : {}),
  });
  if (!result.sent) return json(502, { error: "send_failed" });
  return json(200, { sent: true, correlationId: message.correlationId });
}
