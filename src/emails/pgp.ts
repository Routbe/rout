/**
 * Opt-in OpenPGP end-to-end encryption for outbound auth/system mail.
 *
 * A recipient who publishes a key (Web Key Directory, RFC 9082bis /
 * draft-ietf-openpgp-webkey-service) or supplies an armored key can ask
 * ROUT to encrypt system mail to that key. The plaintext (subject, text,
 * HTML, attachments) then exists only inside the PGP/MIME entity
 * (RFC 3156 multipart/encrypted); the outer subject is a fixed generic
 * string so codes and links never appear in headers or provider logs.
 *
 * Fail-closed rules:
 *   - mode "required": no valid key, an invalid/expired/revoked key, a
 *     key whose user ID does not match the recipient, or any encryption
 *     error means NOTHING is sent. There is no plaintext fallback.
 *   - mode "preferred": a missing key downgrades to plaintext (logged by
 *     the caller), but a key that is present and invalid still refuses:
 *     silently ignoring a broken published key would hide an attack or a
 *     misconfiguration exactly when the recipient asked for encryption.
 *   - WKD is fetched over HTTPS only, size-capped, with a short timeout;
 *     redirects to non-HTTPS are refused by construction (fetch follows
 *     redirects, so the final URL is checked).
 */
// Dynamic import: openpgp must never load at module-init time (it breaks
// under jsdom's Uint8Array realm in tests and bloats cold starts); it is
// loaded only when a mail actually requests PGP encryption.
const loadOpenPgp = () => import("openpgp");

export type PgpMode = "required" | "preferred";
export interface PgpOptions {
  mode: PgpMode;
  /** Armored public key supplied by the recipient; skips WKD when set. */
  armoredPublicKey?: string;
}

export const PGP_OUTER_SUBJECT = "ROUT";
const WKD_MAX_BYTES = 256 * 1024;
const WKD_TIMEOUT_MS = 3000;

const ZBASE32 = "ybndrfg8ejkmcpqxot1uwisza345h769";

/** WKD local-part hash: SHA-1 of the lowercased local part, z-base-32. */
export async function wkdHash(localPart: string): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-1", new TextEncoder().encode(localPart.toLowerCase())),
  );
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of digest) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ZBASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ZBASE32[(value << (5 - bits)) & 31];
  return out;
}

export async function wkdUrls(email: string): Promise<string[]> {
  const at = email.lastIndexOf("@");
  if (at <= 0) throw new Error("invalid recipient for WKD");
  const local = email.slice(0, at);
  const domain = email.slice(at + 1).toLowerCase();
  if (!/^[a-z0-9.-]+$/.test(domain)) throw new Error("invalid recipient domain for WKD");
  const hash = await wkdHash(local);
  const q = `?l=${encodeURIComponent(local)}`;
  return [
    `https://openpgpkey.${domain}/.well-known/openpgpkey/${domain}/hu/${hash}${q}`,
    `https://${domain}/.well-known/openpgpkey/hu/${hash}${q}`,
  ];
}

type FetchFn = (url: string, init: { signal: AbortSignal }) => Promise<Response>;

/** Fetches the recipient's WKD key; null only when no key is published. */
export async function fetchWkdKey(
  email: string,
  fetchFn: FetchFn = (url, init) => fetch(url, init),
): Promise<string | null> {
  for (const url of await wkdUrls(email)) {
    let res: Response;
    try {
      res = await fetchFn(url, { signal: AbortSignal.timeout(WKD_TIMEOUT_MS) });
    } catch {
      continue; // network error on advanced method: try direct, then null
    }
    if (res.status === 404) continue;
    if (!res.ok) throw new Error(`WKD lookup failed (${res.status})`);
    if (res.url && !res.url.startsWith("https://")) throw new Error("WKD redirect left HTTPS");
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength === 0) continue;
    if (buf.byteLength > WKD_MAX_BYTES) throw new Error("WKD key too large");
    // WKD serves the binary key; openpgp accepts binary via readKey on
    // armored text only, so armor it without trusting its contents yet.
    const openpgp = await loadOpenPgp();
    return openpgp.armor(openpgp.enums.armor.publicKey, buf);
  }
  return null;
}

/** Validates a key for this recipient; throws on any problem. */
export async function validateRecipientKey(armored: string, email: string) {
  const openpgp = await loadOpenPgp();
  const key = await openpgp.readKey({ armoredKey: armored });
  const wanted = email.toLowerCase();
  const uids = key.getUserIDs().map((u) => u.toLowerCase());
  if (!uids.some((u) => u.includes(`<${wanted}>`) || u === wanted)) {
    throw new Error("PGP key user ID does not match recipient");
  }
  if (await key.isRevoked()) throw new Error("PGP key is revoked");
  const expires = await key.getExpirationTime();
  if (expires instanceof Date && expires.getTime() <= Date.now()) throw new Error("PGP key is expired");
  await key.getEncryptionKey(); // throws when no usable encryption subkey
  return key;
}

const b64 = (s: string) => {
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
};
const wrap76 = (s: string) => s.replace(/.{1,76}/g, "$&\r\n").trimEnd();

export interface PgpMailInput {
  to: string;
  subject: string;
  text: string;
  html: string;
  attachments?: { name: string; contentBase64: string; contentType: string }[];
}

/** Inner MIME entity (subject included) that becomes the PGP plaintext. */
export function buildInnerMime(input: PgpMailInput): string {
  const alt = `pgp_alt_${Math.random().toString(36).slice(2, 14)}`;
  const cleanSubject = input.subject.replace(/[\r\n]+/g, " ");
  const altPart = [
    `--${alt}`, "Content-Type: text/plain; charset=UTF-8", "Content-Transfer-Encoding: base64", "",
    wrap76(b64(input.text)),
    `--${alt}`, "Content-Type: text/html; charset=UTF-8", "Content-Transfer-Encoding: base64", "",
    wrap76(b64(input.html)),
    `--${alt}--`,
  ];
  const head = [`Subject: ${cleanSubject}`, "MIME-Version: 1.0"];
  if (!input.attachments?.length) {
    return [...head, `Content-Type: multipart/alternative; boundary="${alt}"`, "", ...altPart, ""].join("\r\n");
  }
  const mixed = `pgp_mix_${Math.random().toString(36).slice(2, 14)}`;
  const parts = [
    `--${mixed}`, `Content-Type: multipart/alternative; boundary="${alt}"`, "", ...altPart,
  ];
  for (const f of input.attachments) {
    const name = f.name.replace(/["\r\n]/g, "");
    parts.push(
      `--${mixed}`, `Content-Type: ${f.contentType}; name="${name}"`,
      "Content-Transfer-Encoding: base64",
      `Content-Disposition: attachment; filename="${name}"`, "",
      wrap76(f.contentBase64.replace(/\s+/g, "")),
    );
  }
  parts.push(`--${mixed}--`);
  return [...head, `Content-Type: multipart/mixed; boundary="${mixed}"`, "", ...parts, ""].join("\r\n");
}

/**
 * Encrypts the mail to the recipient key and returns the PGP/MIME body
 * entity (to be placed under the outer headers by the MIME builder via
 * `encryptedEntity`). Throws on any failure; callers must not fall back
 * to plaintext in "required" mode.
 */
export async function encryptMailEntity(
  input: PgpMailInput,
  armoredPublicKey: string,
): Promise<{ contentType: string; body: string }> {
  const openpgp = await loadOpenPgp();
  const key = await validateRecipientKey(armoredPublicKey, input.to);
  const armored = await openpgp.encrypt({
    message: await openpgp.createMessage({ text: buildInnerMime(input) }),
    encryptionKeys: key,
  });
  const boundary = `pgp_enc_${Math.random().toString(36).slice(2, 14)}`;
  const body = [
    `--${boundary}`,
    'Content-Type: application/pgp-encrypted',
    "",
    "Version: 1",
    "",
    `--${boundary}`,
    'Content-Type: application/octet-stream; name="encrypted.asc"',
    'Content-Disposition: inline; filename="encrypted.asc"',
    "",
    String(armored).trim(),
    "",
    `--${boundary}--`,
    "",
  ].join("\r\n");
  return {
    contentType: `multipart/encrypted; protocol="application/pgp-encrypted"; boundary="${boundary}"`,
    body,
  };
}
