/**
 * Uniform outbound mail transport layer (Phase 6A sovereign exit).
 *
 * Sovereign transports:
 *   - "internal-relay": admin build only. The admin app holds zero
 *     provider credentials and POSTs typed, HMAC-signed messages to
 *     the public app over the internal mail-relay network
 *     (src/emails/mail-relay.ts). Refused on any non-admin build, and
 *     refused while BREVO_API_KEY / SMTP_PASS_* are still present in
 *     the admin env — relay mode and provider credentials never mix.
 *   - "infomaniak-smtp": Infomaniak submission (mail.infomaniak.com), the
 *     current production path.
 *   - "6a-direct": ROUT's own Stalwart submission service (Phase 6A engine),
 *     configured explicitly; there is no default host and no fallback.
 *
 * Selection rules, fail-closed:
 *   - MAIL_TRANSPORT, when set, must be exactly "6a-direct",
 *     "infomaniak-smtp" or "internal-relay" (admin build only). Any
 *     other value (including "brevo"/"postmark")
 *     refuses to send; a typo can never silently reroute auth mail.
 *   - When MAIL_TRANSPORT is unset, the legacy MAIL_PROVIDER is honoured
 *     for the staged cutover only: "brevo" keeps the temporary Brevo driver,
 *     "postmark" refuses (removed), "infomaniak"/unset selects
 *     infomaniak-smtp. An unrecognised legacy value keeps today's behaviour
 *     (infomaniak-smtp) but is surfaced as a warning, because production
 *     currently carries such a value and breaking live auth mail on merge
 *     is not acceptable; setting MAIL_TRANSPORT removes that leniency.
 *   - A selected transport that is incompletely configured refuses; it
 *     never falls back to another provider. In particular 6a-direct never
 *     falls back to Infomaniak or Brevo, and vice versa.
 *
 * Pure resolver over an env map: no I/O, fully testable.
 */

import { mailRelaySecret, resolveMailRelayUrl } from "./mail-relay";

export type Mailbox = "auth" | "system";
export type SovereignTransport = "6a-direct" | "infomaniak-smtp" | "internal-relay";

export interface SmtpTransportConfig {
  kind: "6a-direct" | "infomaniak-smtp";
  host: string;
  port: 465 | 587;
  user: string;
  pass: string;
  /** Envelope/header sender; always the mailbox address on rout.be. */
  fromEmail: string;
}

export interface RelayTransportConfig {
  kind: "internal-relay";
  url: string;
}

export type ResolvedTransport =
  | { ok: true; transport: SmtpTransportConfig; warning?: string }
  | { ok: true; transport: RelayTransportConfig; warning?: string }
  | { ok: true; transport: { kind: "legacy-brevo" }; warning: string }
  | { ok: false; error: string };

type Env = Record<string, string | undefined>;


const clean = (v: string | undefined) => {
  const t = v?.trim();
  return t ? t : undefined;
};

/** Hosts that would mean the "sovereign" transport is not sovereign. */
const FORBIDDEN_6A_HOST = /(^|\.)(infomaniak\.com|brevo\.com|sendinblue\.com|improvmx\.com|postmarkapp\.com)$/i;

function smtpPort(raw: string | undefined, fallback: number): 465 | 587 | null {
  const port = raw === undefined ? fallback : Number(raw);
  return port === 465 || port === 587 ? port : null;
}

function infomaniak(env: Env, box: Mailbox, warning?: string): ResolvedTransport {
  const host = clean(env["SMTP_HOST"]) ?? "mail.infomaniak.com";
  const port = smtpPort(clean(env["SMTP_PORT"]), 465);
  const user = clean(env[box === "auth" ? "SMTP_USER_AUTH" : "SMTP_USER_SYSTEM"]) ?? `${box}@rout.be`;
  const pass = env[box === "auth" ? "SMTP_PASS_AUTH" : "SMTP_PASS_SYSTEM"];
  if (!pass) return { ok: false, error: `E-mailverzending is niet geconfigureerd (SMTP_PASS_${box.toUpperCase()} ontbreekt).` };
  if (port === null) return { ok: false, error: "SMTP_PORT moet 465 of 587 zijn; verzending geweigerd." };
  return {
    ok: true,
    transport: { kind: "infomaniak-smtp", host, port, user, pass, fromEmail: user },
    ...(warning ? { warning } : {}),
  };
}

function direct6a(env: Env, box: Mailbox): ResolvedTransport {
  const host = clean(env["MAIL_6A_SMTP_HOST"]);
  if (!host) return { ok: false, error: "MAIL_TRANSPORT=6a-direct maar MAIL_6A_SMTP_HOST ontbreekt; geen fallback, verzending geweigerd." };
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(host) || FORBIDDEN_6A_HOST.test(host)) {
    return { ok: false, error: "MAIL_6A_SMTP_HOST is geen geldige eigen 6A-host; verzending geweigerd." };
  }
  const port = smtpPort(clean(env["MAIL_6A_SMTP_PORT"]), 587);
  if (port === null) return { ok: false, error: "MAIL_6A_SMTP_PORT moet 465 of 587 zijn; verzending geweigerd." };
  const user = clean(env[box === "auth" ? "MAIL_6A_USER_AUTH" : "MAIL_6A_USER_SYSTEM"]) ?? `${box}@rout.be`;
  if (!user.endsWith("@rout.be")) return { ok: false, error: "6A-mailbox moet een @rout.be-adres zijn; verzending geweigerd." };
  const pass = env[box === "auth" ? "MAIL_6A_PASS_AUTH" : "MAIL_6A_PASS_SYSTEM"];
  if (!pass) return { ok: false, error: `MAIL_TRANSPORT=6a-direct maar MAIL_6A_PASS_${box.toUpperCase()} ontbreekt; geen fallback, verzending geweigerd.` };
  return { ok: true, transport: { kind: "6a-direct", host, port, user, pass, fromEmail: user } };
}

function internalRelay(env: Env): ResolvedTransport {
  if (clean(env["APP_MODE"]) !== "admin") {
    return { ok: false, error: "MAIL_TRANSPORT=internal-relay is alleen voor de admin-build; verzending geweigerd." };
  }
  // Relay mode proves the provider credentials are gone. If they are
  // still in the bundle, refuse: a half-migrated admin env must never
  // silently keep the old shared Brevo key / SMTP passwords alive.
  const leftovers = ["BREVO_API_KEY", "SMTP_PASS_AUTH", "SMTP_PASS_SYSTEM", "MAIL_PROVIDER"]
    .filter((name) => clean(env[name]) !== undefined);
  if (leftovers.length > 0) {
    return { ok: false, error: `MAIL_TRANSPORT=internal-relay maar provider-credentials nog aanwezig (${leftovers.join(", ")}); verzending geweigerd.` };
  }
  const url = resolveMailRelayUrl(env);
  if (!url) return { ok: false, error: "MAIL_TRANSPORT=internal-relay maar ROUT_MAIL_RELAY_URL ontbreekt of is geen interne relay-URL; verzending geweigerd." };
  if (!mailRelaySecret(env)) return { ok: false, error: "MAIL_TRANSPORT=internal-relay maar ROUT_MAIL_RELAY_SECRET ontbreekt of is te kort; verzending geweigerd." };
  return { ok: true, transport: { kind: "internal-relay", url } };
}

export function resolveMailTransport(env: Env, box: Mailbox): ResolvedTransport {
  const explicit = clean(env["MAIL_TRANSPORT"])?.toLowerCase();
  if (explicit !== undefined) {
    if (explicit === "6a-direct") return direct6a(env, box);
    if (explicit === "infomaniak-smtp") return infomaniak(env, box);
    if (explicit === "internal-relay") return internalRelay(env);
    return {
      ok: false,
      error: `MAIL_TRANSPORT=${explicit} bestaat niet; alleen 6a-direct, infomaniak-smtp of internal-relay (admin). Verzending geweigerd (geen Brevo/Postmark-fallback).`,
    };
  }
  const legacy = clean(env["MAIL_PROVIDER"])?.toLowerCase();
  if (legacy === "brevo") {
    return { ok: true, transport: { kind: "legacy-brevo" }, warning: "MAIL_PROVIDER=brevo is de tijdelijke legacy-route; zet MAIL_TRANSPORT voor de 6A-exit." };
  }
  if (legacy === "postmark") {
    return { ok: false, error: "Mail geblokkeerd: MAIL_PROVIDER=postmark is verwijderd. Gebruik MAIL_TRANSPORT=infomaniak-smtp of 6a-direct." };
  }
  if (legacy === undefined || legacy === "infomaniak") return infomaniak(env, box);
  return { ok: false, error: "MAIL_PROVIDER heeft een onherkende waarde; verzending geweigerd (geen stille SMTP-fallback). Zet MAIL_PROVIDER=brevo of MAIL_TRANSPORT." };
}

/** True when at least one mailbox can send through the resolved transport. */
export function transportConfigured(env: Env): boolean {
  return (["auth", "system"] as const).some((box) => {
    const r = resolveMailTransport(env, box);
    return r.ok;
  });
}
