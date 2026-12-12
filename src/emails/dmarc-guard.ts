/**
 * DMARC guard for external mail providers (Brevo, Postmark fallback).
 *
 * rout.be publishes DMARC p=reject and its SPF/DKIM only cover Infomaniak,
 * so mail sent as @rout.be through Brevo or Postmark fails DMARC alignment
 * and is rejected by strict receivers (e.g. Gmail). Brevo DKIM is set up
 * for the send.rout.be subdomain, so Brevo senders are rewritten
 * auth@rout.be -> auth@send.rout.be (display name and Reply-To
 * hallo@rout.be stay unchanged; DKIM d=send.rout.be then aligns with the
 * From domain). For Postmark no DKIM/SPF alignment is proven for either
 * domain, so @rout.be senders are blocked instead of rewritten: fail
 * closed with a clear error rather than sending DMARC-failing mail.
 * Only an explicit @send.rout.be sender is allowed through Postmark, for
 * when its DKIM there has been verified. Any other sender domain is
 * blocked for both providers. The Infomaniak SMTP path never passes
 * through this guard and keeps sending as @rout.be unchanged.
 */

export type ExternalMailProvider = "brevo" | "postmark";

export const EXTERNAL_SENDER_DOMAIN = "send.rout.be";
const APEX_DOMAIN = "rout.be";

export type SenderGuardResult =
  | { ok: true; email: string; rewritten: boolean }
  | { ok: false; error: string };

function blocked(provider: ExternalMailProvider, email: string, domain: string): SenderGuardResult {
  const label = provider === "brevo" ? "Brevo" : "Postmark";
  return {
    ok: false,
    error:
      `Mail geblokkeerd (DMARC): ${label} mag niet verzenden als ${email} — ` +
      `${domain} heeft geen bewezen SPF/DKIM-alignment bij ${label} en rout.be publiceert DMARC p=reject. ` +
      `Gebruik Infomaniak SMTP, of verifieer eerst DKIM voor ${EXTERNAL_SENDER_DOMAIN} bij ${label} en verzend dan expliciet als @${EXTERNAL_SENDER_DOMAIN}.`,
  };
}

/** Pure guard: decides the From address an external provider may use. */
export function guardExternalSender(provider: ExternalMailProvider, email: string): SenderGuardResult {
  const trimmed = email.trim();
  const at = trimmed.lastIndexOf("@");
  const local = at > 0 ? trimmed.slice(0, at) : "";
  const domain = at > 0 ? trimmed.slice(at + 1).toLowerCase() : "";
  if (!local || !domain || /[\s<>"]/.test(trimmed)) {
    return { ok: false, error: `Mail geblokkeerd (DMARC): ongeldig afzenderadres voor externe provider: ${email}` };
  }
  if (domain === EXTERNAL_SENDER_DOMAIN) return { ok: true, email: `${local}@${domain}`, rewritten: false };
  if (domain === APEX_DOMAIN && provider === "brevo") {
    return { ok: true, email: `${local}@${EXTERNAL_SENDER_DOMAIN}`, rewritten: true };
  }
  return blocked(provider, trimmed, domain);
}
