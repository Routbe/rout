/**
 * Central transactional mailer — Infomaniak SMTP (Swiss), primary and only by default.
 *
 * Every system e-mail (sign-in codes, security notices, parental consent,
 * receipts) goes through `sendMail`. The message is built by the pure
 * `buildMimeMessage` (src/emails/mime.ts), so the privacy rules are testable:
 *   - no tracking: no pixel, no link rewriting, links stay pure https://rout.be/…
 *   - no List-* / Precedence / X-Campaign / X-Mailin-* headers on auth or
 *     transactional mail, ever. The one exception is the notification
 *     plane: a category canUnsubscribeNotification() allows (today
 *     node_expiry) carries the policy-minted RFC 8058 one-click
 *     List-Unsubscribe pair, so the recipient can stop notification mail
 *     from the mail client. Callers cannot inject List-* headers; the
 *     pair travels as a typed field validated in mime.ts.
 *   - unique cryptographic Message-ID <id@rout.be> + X-Entity-Ref-ID per mail
 *   - auth mail from auth@rout.be, system mail from system@rout.be, Reply-To hallo@rout.be
 * Transport selection lives in transport.ts: the uniform sovereign layer
 * is MAIL_TRANSPORT=6a-direct (own Stalwart submission) or
 * infomaniak-smtp, fail-closed with no cross-provider fallback. The
 * temporary Brevo driver remains reachable only through the legacy
 * MAIL_PROVIDER=brevo while MAIL_TRANSPORT is unset (staged 6A exit);
 * Postmark is removed and refuses. Opt-in OpenPGP encryption (pgp.ts)
 * runs before any transport sees plaintext.
 *
 * Never throws: a failing mail must not break a webhook or a sign-up.
 */

import { maskEmail } from "@/lib/security/redact";
import { buildMimeMessage, newMessageId } from "./mime";
import { sendViaSmtp, SmtpError } from "./smtp.server";
import { buildBrevoPayload, sendViaBrevo } from "./brevo-driver";
import { brevoKeyStatus } from "@/lib/brevo-key";
import { resolveMailTransport } from "./transport";
import { encryptMailEntity, fetchWkdKey, PGP_OUTER_SUBJECT, type PgpOptions } from "./pgp";
import type { EmailCategory } from "./template-ids";

export const AUTH_SENDER = "ROUT Authentication <auth@rout.be>";
export const SYSTEM_SENDER = "ROUT System <system@rout.be>";
export const REPLY_TO = { email: "hallo@rout.be", name: "ROUT" };
export const SMTP_TIMEOUT_MS = 4000;

type Mailbox = "auth" | "system";
export interface SmtpAccount { host: string; port: number; user: string; pass: string }

/** Reads the Infomaniak account for a mailbox; null when not configured. */
export function smtpAccount(box: Mailbox): SmtpAccount | null {
  const host = process.env["SMTP_HOST"]?.trim() || "mail.infomaniak.com";
  const port = Number(process.env["SMTP_PORT"] ?? 465);
  const user = process.env[box === "auth" ? "SMTP_USER_AUTH" : "SMTP_USER_SYSTEM"]?.trim() || `${box}@rout.be`;
  const pass = process.env[box === "auth" ? "SMTP_PASS_AUTH" : "SMTP_PASS_SYSTEM"];
  if (!pass || (port !== 465 && port !== 587)) return null;
  return { host, port, user, pass };
}

/** Categories sent from auth@rout.be; everything else uses system@rout.be. */
const SECURITY_CATEGORIES = new Set([
  "login", "recovery", "email_change", "reauthentication", "confirmation", "security", "merge", "deletion",
]);

/** Headers that would make a client treat the mail as a list or newsletter. */

export interface MailOptions {
  notificationUserId?: string;
  to: string;
  subject?: string;
  html?: string;
  text?: string;
  /** Legacy (former provider templates); ignored — every mail is rendered by us. */
  templateId?: number;
  category?: EmailCategory;
  language?: unknown;
  /** Legacy template params; only logged as a redacted summary. */
  params?: Record<string, unknown>;
  replyTo?: { email: string; name?: string };
  tags?: string[];
  attachments?: { name: string; contentBase64: string }[];
  /** Legacy flag; our rendered HTML is always the only body. */
  htmlFirst?: boolean;
  skipAdminAlert?: boolean;
  correlationId?: string;
  /** Opt-in OpenPGP encryption to the recipient (pgp.ts). Default off. */
  pgp?: PgpOptions;
}

export interface AdminAlertParams {
  FAILED_TEMPLATE_ID: number | string;
  USED_FALLBACK_ID: number | string;
  RECIPIENT_EMAIL: string;
  REASON: string;
}

/** Every mail is tagged transactional (+ security for auth mails); caller tags are kept. */
export function transactionalTags(category?: string, extra?: string[]): string[] {
  const tags = ["transactional"];
  if (category && SECURITY_CATEGORIES.has(category)) tags.push("security", "auth");
  if (category === "login") tags.push("otp");
  for (const t of extra ?? []) if (t && !tags.includes(t)) tags.push(t);
  return tags;
}

export function senderFor(category?: string, tags?: string[]): string {
  const auth = (category && SECURITY_CATEGORIES.has(category)) || tags?.some((t) => t === "auth" || t === "otp");
  return auth ? AUTH_SENDER : SYSTEM_SENDER;
}

function adminAddress(): string {
  return process.env["CONTACT_ADMIN_EMAIL"] ?? process.env["ADMIN_EMAIL"] ?? "hallo@rout.be";
}

export function isMailConfigured(): boolean {
  const auth = resolveMailTransport(process.env, "auth");
  const system = resolveMailTransport(process.env, "system");
  const usable = (r: typeof auth) =>
    r.ok && (r.transport.kind !== "legacy-brevo" || brevoKeyStatus().key !== null);
  return usable(auth) || usable(system);
}

function splitSender(sender: string): { name: string; email: string } {
  const m = /^(.*)<([^>]+)>$/.exec(sender);
  return { name: (m?.[1] ?? "").trim(), email: (m?.[2] ?? sender).trim() };
}

export function newCorrelationId(): string {
  const rand = Math.random().toString(36).slice(2, 8);
  return `mail_${Date.now().toString(36)}_${rand}`;
}

export function textFromHtml(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function mimeFor(name: string): string {
  const ext = name.split(".").pop()?.toLowerCase();
  return ext === "pdf" ? "application/pdf" : ext === "png" ? "image/png" : ext === "jpg" || ext === "jpeg" ? "image/jpeg" : ext === "txt" ? "text/plain" : ext === "ics" ? "text/calendar" : "application/octet-stream";
}

/** Log-safe view of params: keys and lengths only. */
export function summariseParams(params?: Record<string, unknown>): Record<string, string> {
  if (!params) return {};
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(params)) {
    if (value === null || value === undefined || value === "") { out[key] = "(empty)"; continue; }
    const text = typeof value === "string" ? value : JSON.stringify(value) ?? "";
    out[key] = SAFE_PARAM_KEYS.has(key.toUpperCase()) && /^[a-z-]{2,10}$/i.test(text) ? text : `<${text.length} chars>`;
  }
  return out;
}
const SAFE_PARAM_KEYS = new Set(["LANG", "LANGUAGE", "LOCALE"]);

const escapeHtml = (v: string) => v.replace(/[&<>"]/g, (c) => (c === "&" ? "&amp;" : c === "<" ? "&lt;" : c === ">" ? "&gt;" : "&quot;"));

/** Fire-and-forget alert to the team when a mail could not be delivered. */
export function notifyAdminOfFallback(params: AdminAlertParams): void {
  void sendMail({
    to: adminAddress(),
    subject: `[ROUT] Mail niet afgeleverd (${params.FAILED_TEMPLATE_ID})`,
    category: "system",
    language: "nl",
    skipAdminAlert: true,
    tags: ["mailer-alert"],
    html:
      `<p>Een systeemmail kon niet worden afgeleverd.</p>` +
      `<p>Onderdeel: <strong>${escapeHtml(String(params.FAILED_TEMPLATE_ID))}</strong><br>` +
      `Ontvanger: ${escapeHtml(maskEmail(params.RECIPIENT_EMAIL))}<br>` +
      `Reden: ${escapeHtml(params.REASON)}</p>`,
  });
}

export async function sendMail(opts: MailOptions): Promise<{ sent: boolean; error?: string }> {
  const deadline = Date.now() + SMTP_TIMEOUT_MS;
  const remaining = () => Math.max(0, deadline - Date.now());
  let listUnsubscribe: { url: string } | undefined;
  if (opts.notificationUserId) {
    try {
      const { notificationMailPolicy } = await import("@/lib/email/unsubscribe.server");
      const { canUnsubscribeNotification } = await import("@/lib/email/unsubscribe-token");
      const policy = await notificationMailPolicy(opts.notificationUserId, opts.category, opts.tags);
      if (!policy.allowed) return { sent: false, error: "Notification email disabled by recipient." };
      // Attach the one-click pair only on the notification plane. The
      // category gate is checked again here so a policy change can never
      // put List-Unsubscribe on auth/security/transactional mail; the
      // URL itself is validated again in mime.ts before it is written.
      if (canUnsubscribeNotification(opts.category, opts.tags)) {
        const header = (policy.headers as Record<string, string>)["List-Unsubscribe"];
        const match = header ? /^<([^<>]+)>$/.exec(header) : null;
        if (match) listUnsubscribe = { url: match[1]! };
      }
    } catch {
      return { sent: false, error: "Notification preference check unavailable." };
    }
  }
  const correlationId = opts.correlationId ?? newCorrelationId();
  const sender = senderFor(opts.category, opts.tags);
  const box: Mailbox = sender === AUTH_SENDER ? "auth" : "system";
  const resolved = resolveMailTransport(process.env, box);
  if (!resolved.ok) {
    console.error("[Mailer] transport refused", { correlationId, provider: "none", errorClass: "transport_config", category: opts.category ?? "(none)" });
    return { sent: false, error: resolved.error };
  }
  if (resolved.warning) console.warn("[Mailer]", resolved.warning, { correlationId });
  const provider = resolved.transport.kind;
  const brevoKey = provider === "legacy-brevo" ? brevoKeyStatus().key : null;
  const account = provider === "legacy-brevo" ? null : resolved.transport;
  if (provider === "legacy-brevo" && !brevoKey) {
    const msg = brevoKeyStatus().error ?? "BREVO_API_KEY ontbreekt.";
    console.error("[Mailer] brevo key refused", { correlationId, provider: "legacy-brevo", errorClass: "brevo_key_config" });
    return { sent: false, error: msg };
  }
  if (!opts.html && !opts.text) {
    console.error("[Mailer] nothing to send: no body supplied", { correlationId, category: opts.category ?? "(none)" });
    return { sent: false, error: "No body was provided for this e-mail." };
  }

  let html = opts.html ?? `<pre>${escapeHtml(opts.text ?? "")}</pre>`;
  if (!/<html[\s>]/i.test(html)) {
    const { brandHtml } = await import("./react/branded.server");
    const branded = await brandHtml(html, { language: opts.language, preview: opts.subject, ...(opts.category ? { category: opts.category } : {}) });
    if (branded) html = branded;
  }
  const text = opts.text ?? textFromHtml(html);
  const subject = opts.subject ?? "ROUT";
  const label = opts.category ?? "mail";

  // Opt-in OpenPGP: encrypt before any transport sees the plaintext.
  // "required" never falls back to plaintext; "preferred" downgrades only
  // when no key is published, never when a published key is invalid.
  let encryptedEntity: { contentType: string; body: string } | undefined;
  let outerSubject = subject;
  if (opts.pgp) {
    if (provider === "legacy-brevo" && opts.pgp.mode === "required") {
      const msg = "PGP-vereiste mail wordt niet via de legacy Brevo-route verstuurd; niets verzonden.";
      console.error("[Mailer] brevo key refused", { correlationId, provider: "legacy-brevo", errorClass: "brevo_key_config" });
      return { sent: false, error: msg };
    }
    try {
      const armored = opts.pgp.armoredPublicKey ?? (await fetchWkdKey(opts.to));
      if (!armored) {
        if (opts.pgp.mode === "required") {
          const msg = "PGP vereist maar geen sleutel gepubliceerd (WKD); niets verzonden.";
          console.error("[Mailer] brevo key refused", { correlationId, provider: "legacy-brevo", errorClass: "brevo_key_config" });
          return { sent: false, error: msg };
        }
        console.warn("[Mailer] PGP preferred but no WKD key; sending plaintext", { correlationId, to: maskEmail(opts.to) });
      } else {
        encryptedEntity = await encryptMailEntity({
          to: opts.to, subject, text, html,
          ...(opts.attachments ? { attachments: opts.attachments.map((f) => ({ ...f, contentType: mimeFor(f.name) })) } : {}),
        }, armored);
        outerSubject = PGP_OUTER_SUBJECT;
      }
    } catch (error) {
      const msg = `PGP-versleuteling mislukt; niets verzonden (${error instanceof Error ? error.message : "onbekend"}).`;
      console.error("[Mailer] brevo key refused", { correlationId, provider: "legacy-brevo", errorClass: "brevo_key_config" });
      return { sent: false, error: msg };
    }
  }
  console.info("[Mailer] sending", { correlationId, provider, to: maskEmail(opts.to), category: opts.category ?? "(none)", params: summariseParams(opts.params) });

  let result: { sent: boolean; error?: string } = { sent: false, error: "Mail provider not configured." };
  if (remaining() === 0) return { sent: false, error: "Mail delivery deadline exceeded." };
  if (brevoKey) {
    if (encryptedEntity) {
      return { sent: false, error: "Versleutelde mail wordt niet via de legacy Brevo-route verstuurd; niets verzonden." };
    }
    try {
      const payload = buildBrevoPayload({
        from: splitSender(sender), to: opts.to, replyTo: opts.replyTo ?? REPLY_TO, subject, html, text,
        messageId: newMessageId(), entityRefId: correlationId, tags: transactionalTags(opts.category, opts.tags),
        ...(listUnsubscribe ? { listUnsubscribe } : {}),
        ...(opts.attachments ? { attachments: opts.attachments } : {}),
      });
      const r = await sendViaBrevo(brevoKey, payload, remaining());
      result = r.sent ? { sent: true } : { sent: false, error: r.error ?? "Brevo failed." };
      console[r.sent ? "info" : "error"]("[Mailer] brevo result", { correlationId, provider: "legacy-brevo", status: r.status ?? null, sent: r.sent, errorClass: r.sent ? null : r.transient ? "brevo_transient" : "brevo_refused", errorName: r.errorName ?? null });
    } catch (error) {
      // DMARC guard refusal: fail closed, nothing is sent.
      result = { sent: false, error: error instanceof Error ? error.message : "Brevo sender blocked." };
      console.error("[Mailer] blocked before Brevo", { correlationId, provider: "legacy-brevo", errorClass: "dmarc_guard" });
    }
  }
  if (account) {
    const from = splitSender(sender);
    const message = buildMimeMessage({
      from: { name: from.name, email: account.fromEmail },
      to: opts.to,
      replyTo: opts.replyTo ?? REPLY_TO,
      subject: outerSubject,
      html: encryptedEntity ? "" : html,
      text: encryptedEntity ? "" : text,
      messageId: newMessageId(),
      entityRefId: correlationId,
      ...(listUnsubscribe ? { listUnsubscribe } : {}),
      ...(encryptedEntity
        ? { encryptedEntity }
        : opts.attachments ? { attachments: opts.attachments.map((f) => ({ ...f, contentType: mimeFor(f.name) })) } : {}),
    });
    try {
      await sendViaSmtp(
        { host: account.host, port: account.port, user: account.user, pass: account.pass, timeoutMs: remaining() },
        { from: account.fromEmail, to: opts.to }, message,
      );
      console.info(`[Mailer] ${label} sent via ${account.kind}`, { correlationId });
      result = { sent: true };
    } catch (error) {
      const transient = !(error instanceof SmtpError) || error.transient;
      result = { sent: false, error: error instanceof Error ? error.message : "SMTP failed." };
      console.error("[Mailer] smtp failed", { correlationId, provider: account.kind, transient, errorClass: "smtp" });
    }
  }
  if (!result.sent && !opts.skipAdminAlert) {
    notifyAdminOfFallback({ FAILED_TEMPLATE_ID: label, USED_FALLBACK_ID: "none", RECIPIENT_EMAIL: opts.to, REASON: `${result.error ?? "unknown"} [${correlationId}]` });
  }
  return result;
}
