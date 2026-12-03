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
  for (const key of ["CRON_SECRET", "BETTER_AUTH_SECRET"]) {
    if ((env[key]?.length ?? 0) < 32) issues.push(`${key}_invalid`);
  }
  // Match evidence-vault's contract: do not force rotation of an existing key.
  if (!/^[A-Za-z0-9]{40,512}$/.test(env["ROUT_EVIDENCE_KEK"] ?? "")) issues.push("ROUT_EVIDENCE_KEK_invalid");
  if (!env["ROUT_VAULT_KEK"]?.trim()) issues.push("ROUT_VAULT_KEK_invalid");
  if ((env["ROUT_SUBJECT_MASTER_KEY"]?.length ?? 0) < 32) issues.push("ROUT_SUBJECT_MASTER_KEY_invalid");
  if (env["CRON_SECRET"] && env["CRON_SECRET"] === env["BETTER_AUTH_SECRET"]) issues.push("secrets_not_independent");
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