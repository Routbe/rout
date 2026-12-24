/**
 * Brevo transactional driver (temporary, MAIL_PROVIDER=brevo).
 * Senders pass the DMARC guard (dmarc-guard.ts): @rout.be is rewritten to
 * @send.rout.be where Brevo DKIM exists; anything else unproven throws.
 * Pure payload builder enforces the shared rules: unique Message-ID +
 * X-Entity-Ref-ID, no caller list/marketing headers (the typed RFC 8058
 * one-click pair from the notification policy is the only List-* ever
 * set, validated in mime.ts), raw links (tracking params
 * like Brevo's `tracking`/link wrapping are never requested; open/click
 * tracking must also stay OFF in Brevo > Transactional > Settings).
 */
import { FORBIDDEN_HEADER, listUnsubscribeHeaders } from "./mime";
import { guardExternalSender } from "./dmarc-guard";

export const BREVO_ENDPOINT = "https://api.brevo.com/v3/smtp/email";

/**
 * CI-only fake endpoint override. Production bundles must never carry
 * BREVO_ENDPOINT_OVERRIDE (bundle validator forbids it); when set it
 * must be https, or http to a private/loopback address with the
 * explicit CI flag, so a stray env value can never reroute auth mail
 * (with its sign-in link) to a third party.
 */
export function brevoEndpoint(env: Record<string, string | undefined> = process.env): string {
  const raw = env["BREVO_ENDPOINT_OVERRIDE"]?.trim();
  if (!raw) return BREVO_ENDPOINT;
  let url: URL;
  try { url = new URL(raw); } catch { throw new Error("BREVO_ENDPOINT_OVERRIDE is not a URL; refusing to send."); }
  if (url.username || url.password) throw new Error("BREVO_ENDPOINT_OVERRIDE carries credentials; refusing to send.");
  if (url.protocol === "https:") return url.toString();
  const privateHost = /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|localhost$|fake-brevo(-public|-admin)?$)/.test(url.hostname);
  if (url.protocol === "http:" && privateHost && env["ROUT_CI_FAKE_BREVO"] === "1") return url.toString();
  throw new Error("BREVO_ENDPOINT_OVERRIDE must be https (or CI fake http on a private address); refusing to send.");
}
export const BREVO_TRACKING_OFF = {
  "X-Mailin-Track": "0",
  "X-Mailin-Track-Opens": "0",
  "X-Mailin-Track-Clicks": "0",
  "X-Mailin-Tag": "transactional",
} as const;
/** "postmark" is a removed legacy value: selecting it fails closed, it never sends. */
export type MailProvider = "brevo" | "infomaniak" | "postmark";

export function mailProvider(): MailProvider {
  const value = process.env["MAIL_PROVIDER"]?.trim().toLowerCase();
  if (value === "brevo") return "brevo";
  if (value === "postmark") return "postmark";
  return "infomaniak";
}

export interface BrevoPayloadInput {
  from: { name: string; email: string };
  to: string;
  replyTo: { email: string; name?: string };
  subject: string;
  html: string;
  text: string;
  messageId: string;
  entityRefId: string;
  tags?: string[];
  extraHeaders?: Record<string, string>;
  /** Typed RFC 8058 one-click unsubscribe; see mime.ts. Caller List-* stays stripped. */
  listUnsubscribe?: { url: string };
  attachments?: { name: string; contentBase64: string }[];
}

export function buildBrevoPayload(input: BrevoPayloadInput): Record<string, unknown> {
  const guarded = guardExternalSender(input.from.email);
  if (!guarded.ok) throw new Error(guarded.error);
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(input.extraHeaders ?? {})) {
    if (!FORBIDDEN_HEADER.test(k) && !/^(message-id|x-entity-ref-id)$/i.test(k)) headers[k] = v;
  }
  // Brevo's own per-message switches (consumed by Brevo, never delivered):
  // no open pixel, no click rewriting — same as the original working setup.
  if (input.listUnsubscribe) {
    for (const [name, value] of listUnsubscribeHeaders(input.listUnsubscribe.url)) {
      headers[name] = value;
    }
  }
  Object.assign(headers, BREVO_TRACKING_OFF);
  headers["Message-ID"] = input.messageId;
  headers["X-Entity-Ref-ID"] = input.entityRefId;
  return {
    sender: { name: input.from.name, email: guarded.email },
    to: [{ email: input.to }],
    replyTo: input.replyTo,
    subject: input.subject,
    htmlContent: input.html,
    textContent: input.text,
    headers,
    ...(input.tags?.length ? { tags: input.tags.slice(0, 10) } : {}),
    ...(input.attachments?.length ? { attachment: input.attachments.map((a) => ({ name: a.name, content: a.contentBase64 })) } : {}),
  };
}

const BACKOFF_MS = [400, 1200];

/** Retry transient failures only within one shared transport deadline. */
export async function sendViaBrevo(key: string, payload: Record<string, unknown>, timeoutMs: number): Promise<{ sent: boolean; error?: string; transient: boolean; status?: number; errorName?: string }> {
  const deadline = Date.now() + timeoutMs;
  let last: { sent: boolean; error?: string; transient: boolean } = { sent: false, error: "Brevo unreachable.", transient: true };
  for (let i = 0; i < 3; i++) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) return { sent: false, error: "Mail delivery deadline exceeded.", transient: true };
    last = await attempt(key, payload, remaining);
    if (last.sent || !last.transient) return last;
    const backoff = BACKOFF_MS[i] ?? 0;
    if (i < 2 && backoff < deadline - Date.now()) await new Promise((r) => setTimeout(r, backoff));
    else return last;
  }
  return last;
}

async function attempt(key: string, payload: Record<string, unknown>, timeoutMs: number): Promise<{ sent: boolean; error?: string; transient: boolean; status?: number; errorName?: string }> {
  try {
    const res = await fetch(brevoEndpoint(), {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "api-key": key },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.ok) return { sent: true, transient: false, status: res.status };
    await res.text().catch(() => "");
    return { sent: false, error: `Brevo refused the message (HTTP ${res.status}).`, transient: res.status >= 500 || res.status === 429 || res.status === 408, status: res.status };
  } catch (error) {
    return { sent: false, error: "Brevo unreachable.", transient: true, errorName: error instanceof Error ? `${error.name}:${(error as {cause?:{code?:string}}).cause?.code ?? ""}` : "unknown" };
  }
}
