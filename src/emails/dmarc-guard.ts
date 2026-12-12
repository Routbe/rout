/**
 * DMARC guard for the Brevo fallback (temporary, Phase 5).
 *
 * rout.be publishes DMARC p=reject and its SPF/DKIM only cover Infomaniak,
 * so mail sent as @rout.be through Brevo fails DMARC alignment and is
 * rejected by strict receivers (e.g. Gmail). Brevo DKIM is set up for the
 * send.rout.be subdomain, so Brevo senders are rewritten
 * auth@rout.be -> auth@send.rout.be (display name and Reply-To
 * hallo@rout.be stay unchanged; DKIM d=send.rout.be then aligns with the
 * From domain). Any other sender domain is blocked fail-closed with a
 * clear error rather than sending DMARC-failing mail. The Infomaniak SMTP
 * primary path never passes through this guard and keeps sending as
 * @rout.be unchanged. There is no Postmark path anymore: it was removed
 * completely instead of being moved to @send.rout.be.
 */

export const EXTERNAL_SENDER_DOMAIN = "send.rout.be";
const APEX_DOMAIN = "rout.be";

export type SenderGuardResult =
  | { ok: true; email: string; rewritten: boolean }
  | { ok: false; error: string };

/** Pure guard: decides the From address Brevo may use. */
export function guardExternalSender(email: string): SenderGuardResult {
  const trimmed = email.trim();
  const at = trimmed.lastIndexOf("@");
  const local = at > 0 ? trimmed.slice(0, at) : "";
  const domain = at > 0 ? trimmed.slice(at + 1).toLowerCase() : "";
  if (!local || !domain || /[\s<>"]/.test(trimmed)) {
    return { ok: false, error: `Mail geblokkeerd (DMARC): ongeldig afzenderadres voor Brevo: ${email}` };
  }
  if (domain === EXTERNAL_SENDER_DOMAIN) return { ok: true, email: `${local}@${domain}`, rewritten: false };
  if (domain === APEX_DOMAIN) {
    return { ok: true, email: `${local}@${EXTERNAL_SENDER_DOMAIN}`, rewritten: true };
  }
  return {
    ok: false,
    error:
      `Mail geblokkeerd (DMARC): Brevo mag niet verzenden als ${trimmed} — ` +
      `${domain} heeft geen bewezen SPF/DKIM-alignment bij Brevo en rout.be publiceert DMARC p=reject. ` +
      `Gebruik Infomaniak SMTP, of verzend expliciet als @${EXTERNAL_SENDER_DOMAIN}.`,
  };
}
