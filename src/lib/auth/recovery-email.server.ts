import { sql } from "@/shared/platform/neon";
import { generateToken } from "./token-hash.server";
import { sha256Hex } from "@/shared/platform/rate-limit-db.server";
import { generateOtp } from "@/lib/phone/otp-rules";
import { localeFromRequest } from "@/lib/email.server";

const PURPOSE = "quarantine-recovery-v1";
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export const RECOVERY_CONFIRM_TTL_SEC = 600;
const norm = (email: string) => email.trim().toLowerCase();
const keyFor = (email: string, challenge: string) => sha256Hex(`${PURPOSE}:${norm(email)}:${challenge}`);

const COPY = {
  nl: ["Bevestig je ROUT-herstelverzoek", "Voer deze code in op het herstelvenster waarin je de aanvraag begon. De code is 10 minuten geldig en eenmalig bruikbaar. Je herstelverzoek wordt pas na bevestiging ingediend; een beheerder moet daarna nog je identiteit controleren.", "Niet aangevraagd? Negeer deze mail. Er is nog geen herstelverzoek ingediend. Deel de code nooit met iemand anders."],
  en: ["Confirm your ROUT recovery request", "Enter this code in the recovery window where you started your request. It expires in 10 minutes and can be used once. Your request is filed only after confirmation; an administrator must still verify your identity afterwards.", "Did not request this? Ignore this email. No recovery request has been filed. Never share the code with anyone."],
  fr: ["Confirmez votre demande de récupération ROUT", "Saisissez ce code dans la fenêtre où vous avez commencé votre demande. Il est valable 10 minutes et à usage unique. La demande est déposée uniquement après confirmation ; un administrateur doit ensuite vérifier votre identité.", "Vous n’avez rien demandé ? Ignorez ce message. Aucune demande de récupération n’a été déposée. Ne partagez jamais ce code."],
  de: ["Bestätige deine ROUT-Wiederherstellungsanfrage", "Gib diesen Code im Fenster ein, in dem du die Anfrage begonnen hast. Er ist 10 Minuten gültig und einmal verwendbar. Erst nach der Bestätigung wird die Anfrage eingereicht; ein Admin muss danach weiterhin deine Identität prüfen.", "Nicht angefordert? Ignoriere diese E-Mail. Es wurde noch keine Wiederherstellungsanfrage eingereicht. Teile den Code niemals mit anderen."],
} as const;

/** Only a short-lived confirmation challenge is stored, never a pending recovery request. */
export async function issueRecoveryConfirmation(email: string, note: string | null, request: Request): Promise<string> {
  const address = norm(email);
  if (!EMAIL.test(address) || address.length > 254) throw new Error("email_invalid");
  const challenge = generateToken();
  const key = await keyFor(address, challenge);
  const code = generateOtp();
  // Domain-separated key: cannot redeem a login code or a Fediverse challenge.
  const payload = JSON.stringify({ purpose: PURPOSE, email: address, note: note?.trim().slice(0, 1000) || null });
  const rows = await sql`select public.rout_stateless_otp_issue('login_code', ${key}, ${await sha256Hex(`${key}:${code}`)}, ${payload}, ${RECOVERY_CONFIRM_TTL_SEC}) as status` as { status: string }[];
  if (rows[0]?.status !== "issued") throw new Error("recovery_confirmation_unavailable");
  const locale = localeFromRequest(request);
  const [subject, intro, warning] = COPY[locale === "nl" || locale === "fr" || locale === "de" ? locale : "en"];
  const { sendMail } = await import("@/emails/send.server");
  const result = await sendMail({
    to: address, category: "recovery", language: locale, subject,
    text: `${subject}\n\n${intro}\n\n${code}\n\n${warning}`,
    html: `<h1>${subject}</h1><p>${intro}</p><p style="font-size:28px;letter-spacing:6px;font-family:monospace">${code}</p><p>${warning}</p>`,
    tags: ["auth", "otp", "recovery-confirmation"],
  });
  if (!result.sent) throw new Error("recovery_confirmation_unavailable");
  return challenge;
}

/** Database-clock expiry, five wrong attempts and atomic single-use consumption. */
export async function consumeRecoveryConfirmation(email: string, challenge: string, code: string): Promise<{ email: string; note: string | null } | null> {
  if (!CHALLENGE.test(challenge) || !/^[0-9]{6}$/.test(code)) return null;
  const rows = await sql`select * from public.rout_stateless_otp_verify('login_code', ${await keyFor(email, challenge)}, ${code})` as { outcome: string; payload: string | null }[];
  if (rows[0]?.outcome !== "ok" || !rows[0].payload) return null;
  const payload: unknown = JSON.parse(rows[0].payload);
  if (!payload || typeof payload !== "object") return null;
  const p = payload as Record<string, unknown>;
  if (p["purpose"] !== PURPOSE || p["email"] !== norm(email) || (p["note"] !== null && typeof p["note"] !== "string")) return null;
  return { email: norm(email), note: p["note"] as string | null };
}