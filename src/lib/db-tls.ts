/**
 * Database TLS policy for every PostgreSQL client this repository opens
 * (web runtime, Omni worker, self-host verification, admin scripts).
 *
 * Gate: nothing changes while the DATABASE_TLS_* names are unset or empty.
 * The driver then keeps today's behaviour, `ssl: "require"` (TLS mandatory,
 * whatever the URL says; the current Neon runtime is untouched). Setting
 * DATABASE_TLS_CA_PEM switches that same connection to verify-full against
 * our own internal CA: the server certificate must chain to that CA and
 * match the DATABASE_URL host (or DATABASE_TLS_SERVERNAME), or the
 * connection is refused. There is no fallback path: a partial, invalid or
 * conflicting configuration throws a fixed error code before any socket is
 * opened, and never silently downgrades to `require`.
 *
 * Optional mTLS: DATABASE_TLS_CERT_PEM + DATABASE_TLS_KEY_PEM present a
 * client certificate (both or neither, only together with the CA). The key
 * must be unencrypted; it belongs in the same SOPS/tmpfs secret delivery as
 * DATABASE_URL, never in git. PEM values may use literal "\n" escapes, as
 * single-line env files require.
 *
 * Server-only module: it imports node:crypto and must never reach a browser
 * bundle. Error messages carry a fixed code and a name, never a value.
 */
import { X509Certificate, createPrivateKey } from "node:crypto";

export type DatabaseTlsOptions =
  | "require"
  | "verify-full"
  | {
      ca: string;
      cert?: string;
      key?: string;
      rejectUnauthorized: true;
      servername?: string;
    };

export const DATABASE_TLS_ENV_NAMES = [
  "DATABASE_TLS_CA_PEM",
  "DATABASE_TLS_CERT_PEM",
  "DATABASE_TLS_KEY_PEM",
  "DATABASE_TLS_SERVERNAME",
] as const;

const MAX_CA_BYTES = 64 * 1024;
const MAX_CERT_BYTES = 16 * 1024;
const MAX_KEY_BYTES = 16 * 1024;

function fail(code: string, detail: string): never {
  throw new Error(`${code}: ${detail}`);
}

/** Trim, and accept the single-line "\n"-escaped PEM form env files need. */
function clean(value: string | undefined): string {
  const trimmed = value?.trim() ?? "";
  return trimmed.includes("\\n") && !trimmed.includes("\n")
    ? trimmed.replaceAll("\\n", "\n")
    : trimmed;
}

/**
 * Strict PEM: only blocks of the expected label(s), valid base64, nothing
 * else in the value. Returns the normalised blocks.
 */
function pemBlocks(value: string, labels: string[], code: string): string[] {
  const pattern = new RegExp(
    `-----BEGIN (${labels.join("|")})-----([A-Za-z0-9+/=\\s]+?)-----END \\1-----`,
    "g",
  );
  const blocks: string[] = [];
  let rest = value;
  for (const match of value.matchAll(pattern)) {
    const body = (match[2] ?? "").replace(/\s+/g, "");
    if (!body || body.length % 4 !== 0 || Buffer.from(body, "base64").length === 0) {
      fail(code, "ongeldige PEM-codering");
    }
    blocks.push(match[0]);
    rest = rest.replace(match[0], "");
  }
  if (!blocks.length || rest.trim() !== "") {
    fail(code, "verwacht uitsluitend PEM-blokken van het juiste type");
  }
  return blocks;
}

function parseCertificate(block: string, code: string): X509Certificate {
  try {
    return new X509Certificate(block);
  } catch {
    return fail(code, "certificaat is niet te lezen");
  }
}

function requireValidity(cert: X509Certificate, now: Date, code: string): void {
  const from = Date.parse(cert.validFrom);
  const to = Date.parse(cert.validTo);
  if (Number.isNaN(from) || Number.isNaN(to) || now.getTime() < from || now.getTime() > to) {
    fail(code, "certificaat is verlopen of nog niet geldig");
  }
}

/** Exact DNS name for SNI/hostname verification; internal suffixes allowed. */
function servername(value: string): string {
  const name = value.toLowerCase();
  const labels = name.split(".");
  if (
    name.length > 253 ||
    labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ||
    /^\d+\.\d+\.\d+\.\d+$/.test(name)
  ) {
    fail(
      "database_tls_servername_invalid",
      "DATABASE_TLS_SERVERNAME moet een exacte DNS-naam zijn (geen wildcard, poort, URL of IP-adres)",
    );
  }
  return name;
}

/**
 * A configured CA must not compete with TLS settings smuggled in the URL:
 * sslmode other than verify-full, or libpq file parameters, would make the
 * effective policy ambiguous, so they fail closed instead of being ignored.
 * Without a CA the URL is left exactly as it is today.
 */
function requireUrlAgreement(connectionString: string | undefined): void {
  if (!connectionString) return;
  let url: URL;
  try {
    url = new URL(connectionString);
  } catch {
    fail("database_tls_url_conflict", "DATABASE_URL is geen geldige URL");
  }
  const modes = url.searchParams.getAll("sslmode");
  if (modes.length > 1 || (modes.length === 1 && modes[0] !== "verify-full")) {
    fail(
      "database_tls_url_conflict",
      "sslmode in DATABASE_URL moet verify-full zijn zodra DATABASE_TLS_CA_PEM is gezet",
    );
  }
  for (const param of ["sslcert", "sslkey", "sslrootcert", "sslcrl", "sslpassword"]) {
    if (url.searchParams.has(param)) {
      fail(
        "database_tls_url_conflict",
        `${param} in DATABASE_URL is niet toegestaan naast DATABASE_TLS_CA_PEM`,
      );
    }
  }
}

/**
 * Resolve the `ssl` option for the postgres driver.
 *
 * Returns "require" (today's behaviour) when no DATABASE_TLS_* name is set.
 * Returns a verify-full option object when DATABASE_TLS_CA_PEM is set.
 * Throws a fixed `database_tls_*` code on any partial or invalid setting.
 */
export function databaseTlsOptions(
  env: Record<string, string | undefined>,
  connectionString?: string,
  now: Date = new Date(),
): DatabaseTlsOptions {
  const caPem = clean(env["DATABASE_TLS_CA_PEM"]);
  const certPem = clean(env["DATABASE_TLS_CERT_PEM"]);
  const keyPem = clean(env["DATABASE_TLS_KEY_PEM"]);
  const name = clean(env["DATABASE_TLS_SERVERNAME"]);

  if (!caPem && !certPem && !keyPem && !name) return "require";
  if (!caPem) {
    fail(
      "database_tls_ca_required",
      "DATABASE_TLS_CERT_PEM, DATABASE_TLS_KEY_PEM en DATABASE_TLS_SERVERNAME vereisen DATABASE_TLS_CA_PEM",
    );
  }
  if (Boolean(certPem) !== Boolean(keyPem)) {
    fail(
      "database_tls_client_pair_incomplete",
      "DATABASE_TLS_CERT_PEM en DATABASE_TLS_KEY_PEM moeten samen worden gezet (mTLS) of allebei leeg blijven",
    );
  }
  requireUrlAgreement(connectionString);

  if (caPem.length > MAX_CA_BYTES) fail("database_tls_ca_invalid", "DATABASE_TLS_CA_PEM is te groot");
  // A bundle is allowed so CA rotation can overlap old and new roots.
  const caBlocks = pemBlocks(caPem, ["CERTIFICATE"], "database_tls_ca_invalid");
  for (const block of caBlocks) {
    const cert = parseCertificate(block, "database_tls_ca_invalid");
    if (!cert.ca) {
      fail("database_tls_ca_invalid", "DATABASE_TLS_CA_PEM moet een CA-certificaat bevatten (CA:TRUE), geen server- of clientcertificaat");
    }
    requireValidity(cert, now, "database_tls_ca_invalid");
  }

  const options: Exclude<DatabaseTlsOptions, "require"> = {
    ca: caBlocks.join("\n"),
    rejectUnauthorized: true,
  };

  if (certPem && keyPem) {
    if (certPem.length > MAX_CERT_BYTES) fail("database_tls_cert_invalid", "DATABASE_TLS_CERT_PEM is te groot");
    const certBlocks = pemBlocks(certPem, ["CERTIFICATE"], "database_tls_cert_invalid");
    if (certBlocks.length !== 1) {
      fail("database_tls_cert_invalid", "DATABASE_TLS_CERT_PEM moet precies één clientcertificaat bevatten");
    }
    const clientCert = parseCertificate(certBlocks[0] as string, "database_tls_cert_invalid");
    if (clientCert.ca) {
      fail("database_tls_cert_invalid", "DATABASE_TLS_CERT_PEM mag geen CA-certificaat zijn");
    }
    requireValidity(clientCert, now, "database_tls_cert_invalid");

    if (keyPem.length > MAX_KEY_BYTES) fail("database_tls_key_invalid", "DATABASE_TLS_KEY_PEM is te groot");
    const keyBlocks = pemBlocks(
      keyPem,
      ["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"],
      "database_tls_key_invalid",
    );
    if (keyBlocks.length !== 1) {
      fail("database_tls_key_invalid", "DATABASE_TLS_KEY_PEM moet precies één private key bevatten");
    }
    try {
      // Unencrypted only: a passphrase would be another secret to manage,
      // and the key already travels through the SOPS/tmpfs secret path.
      createPrivateKey(keyBlocks[0] as string);
    } catch {
      fail("database_tls_key_invalid", "DATABASE_TLS_KEY_PEM is geen leesbare onversleutelde private key");
    }
    // A cert/key mismatch is left to the TLS handshake, which fails closed;
    // it can never fall back to an unauthenticated connection.
    options.cert = certBlocks[0];
    options.key = keyBlocks[0];
  }

  if (name) options.servername = servername(name);
  return options;
}
