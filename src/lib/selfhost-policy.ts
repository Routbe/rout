import { parseTrustedPeers } from "@/shared/platform/client-ip";

/** Strict ASCII DNS names only: no URL, port, wildcard, address or normalization tricks. */
export function tlsDomain(raw: string | null): string | null {
  if (!raw || raw.length > 253 || raw !== raw.trim()) return null;
  const domain = raw.toLowerCase();
  const labels = domain.split(".");
  if (labels.length < 2 || !/[a-z]/.test(labels.at(-1) ?? "")) return null;
  if (labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return null;
  if (domain === "localhost" || domain.endsWith(".localhost") || domain.endsWith(".local") || domain.endsWith(".internal")) return null;
  return domain;
}

export function selfhostConfigIssues(env: Record<string, string | undefined>): string[] {
  const issues: string[] = [];
  const admin = env["APP_MODE"] === "admin";
  if (env["APP_MODE"] && !["public", "admin"].includes(env["APP_MODE"])) issues.push("APP_MODE_invalid");
  // Standby (blue/green node beside live) is an explicit boolean: a typo
  // must fail startup, never silently run cron on both nodes.
  if (env["ROUT_STANDBY"] && !["true", "false"].includes(env["ROUT_STANDBY"])) issues.push("ROUT_STANDBY_invalid");
  // Trusted forwarding-header peers: loopback + the pinned Docker bridge
  // gateway only (DNAT publish presents the gateway, not 127.0.0.1; see
  // client-ip.ts). A malformed or public entry is a startup failure,
  // never a silently wider trust boundary.
  if (parseTrustedPeers(env["ROUT_TRUSTED_PEERS"]).invalid.length) issues.push("ROUT_TRUSTED_PEERS_invalid");
  // Admin is a separate deployment and must boot without vault/evidence/
  // subject/cron key material. Presence is a governance failure, not a
  // convenience fallback (KEK stays strictly out of rout-admin).
  if (admin) {
    for (const key of ["CRON_SECRET", "ROUT_EVIDENCE_KEK", "ROUT_VAULT_KEK", "PSP_ENCRYPTION_KEY", "ROUT_SUBJECT_MASTER_KEY", "OPENBAO_ADDR", "OPENBAO_ROLE_ID_FILE", "OPENBAO_SECRET_ID_FILE"]) {
      if (env[key]?.trim()) issues.push(`${key}_forbidden`);
    }
    if (env["ROUT_KEK_PROVIDER"]?.trim()) issues.push("ROUT_KEK_PROVIDER_forbidden");
  }
  for (const key of admin ? ["BETTER_AUTH_SECRET"] : ["CRON_SECRET", "BETTER_AUTH_SECRET"]) {
    if ((env[key]?.length ?? 0) < 32) issues.push(`${key}_invalid`);
  }
  if (!admin && !/^[A-Za-z0-9]{40,512}$/.test(env["ROUT_EVIDENCE_KEK"] ?? "")) issues.push("ROUT_EVIDENCE_KEK_invalid");
  // Key custody (docs/security/OPENBAO-TRANSIT.md): env mode keeps the
  // static vault KEK; openbao-transit mode forbids static KEKs entirely and
  // requires the OpenBao AppRole file configuration instead.
  const kekProvider = env["ROUT_KEK_PROVIDER"]?.trim();
  if (admin) {
    // No KEK provider on admin in either custody world.
  } else if (!kekProvider || kekProvider === "env") {
    if (!env["ROUT_VAULT_KEK"]?.trim()) issues.push("ROUT_VAULT_KEK_invalid");
    if (env["OPENBAO_ADDR"]?.trim()) issues.push("OPENBAO_ADDR_invalid");
  } else if (kekProvider === "openbao-transit") {
    if (env["ROUT_VAULT_KEK"]?.trim()) issues.push("ROUT_VAULT_KEK_forbidden");
    if (env["PSP_ENCRYPTION_KEY"]?.trim()) issues.push("PSP_ENCRYPTION_KEY_forbidden");
    try {
      const addr = new URL(env["OPENBAO_ADDR"] ?? "");
      if (addr.protocol !== "https:" || addr.username || addr.password || addr.pathname !== "/") issues.push("OPENBAO_ADDR_invalid");
    } catch { issues.push("OPENBAO_ADDR_invalid"); }
    if (!env["OPENBAO_ROLE_ID_FILE"]?.trim()) issues.push("OPENBAO_ROLE_ID_FILE_invalid");
    if (!env["OPENBAO_SECRET_ID_FILE"]?.trim()) issues.push("OPENBAO_SECRET_ID_FILE_invalid");
    const mount = env["OPENBAO_TRANSIT_MOUNT"]?.trim();
    if (mount && !/^[a-z0-9][a-z0-9-]{0,63}$/.test(mount)) issues.push("OPENBAO_TRANSIT_MOUNT_invalid");
  } else {
    issues.push("ROUT_KEK_PROVIDER_invalid");
  }
  if (!admin && (env["ROUT_SUBJECT_MASTER_KEY"]?.length ?? 0) < 32) issues.push("ROUT_SUBJECT_MASTER_KEY_invalid");
  if (!admin && env["CRON_SECRET"] && env["CRON_SECRET"] === env["BETTER_AUTH_SECRET"]) issues.push("secrets_not_independent");
  try {
    const origin = new URL(env["PUBLIC_ORIGIN"] ?? "");
    if (origin.protocol !== "https:" || origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash) issues.push("PUBLIC_ORIGIN_invalid");
  } catch { issues.push("PUBLIC_ORIGIN_invalid"); }
  try {
    const db = new URL(env["DATABASE_URL"] ?? "");
    if (!["postgres:", "postgresql:"].includes(db.protocol) || decodeURIComponent(db.username) !== "rout_app") issues.push("DATABASE_URL_role_invalid");
  } catch { issues.push("DATABASE_URL_invalid"); }
  return issues;
}

/** Only the expected operational release can pass the public health pre-flight. */
export function selfhostHealthValid(status: number, body: unknown, schema: string): boolean {
  if (status !== 200 || !body || typeof body !== "object") return false;
  return "status" in body && body.status === "operational" &&
    "schema" in body && body.schema === schema;
}