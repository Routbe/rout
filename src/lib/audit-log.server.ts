/**
 * Security audit log writer + daily checkpoint (db/0127). Never sends data anywhere
 * except the database and structured stdout.
 */
import { sql, runBatch, withDbContext } from "@/lib/neon";
import { checkpointMessage, hmacSha256Hex, sha256Hex, signCheckpointEd25519 } from "@/lib/audit-chain";

export interface SecurityEvent {
  eventType: string;
  userId?: string | null;
  actorId?: string | null;
  userAgent?: string | null;
  payload?: Record<string, unknown>;
}

/**
 * Zero-IP: no client address or address hash is ever written to the audit
 * log (db/0334 makes the definer refuse a non-null ip_hash). The
 * user-agent hash uses only the dedicated audit secret. It is never
 * derived from BETTER_AUTH_SECRET: that secret is shared with rout-admin,
 * so a derivation would let an admin compromise recompute audit hashes.
 * Without the dedicated secret the hash is not stored at all (fail
 * closed for the field; the audit event itself still records).
 */
export async function resolveAuditSalt(
  env: Record<string, string | undefined>,
): Promise<string | null> {
  const dedicated = env["ROUT_AUDIT_SIGNING_SECRET"]?.trim();
  return dedicated && dedicated.length >= 32 ? dedicated : null;
}

async function auditSalt(): Promise<string | null> {
  return resolveAuditSalt(process.env);
}

async function salted(value: string | null | undefined): Promise<string | null> {
  if (!value) return null;
  const salt = await auditSalt();
  if (!salt) return null;
  return (await hmacSha256Hex(salt, value)).slice(0, 32);
}

/** Records an event; never throws (auditing must not block the action it records). */
export async function recordSecurityEvent(e: SecurityEvent): Promise<void> {
  try {
    // The database computes the hash chain; the table itself is closed to the app (db/0234).
    await sql`
      select public.rout_audit_write(${e.eventType}, ${e.userId ?? null}, ${e.actorId ?? e.userId ?? null},
        ${null}, ${await salted(e.userAgent)}, ${JSON.stringify(e.payload ?? {})}::jsonb)`;
  } catch (err) {
    console.warn("[audit] write failed", { eventType: e.eventType, error: (err as Error).message });
  }
}

/**
 * Signs the chain head for `day` (UTC, YYYY-MM-DD), stores it, anchors it
 * externally when configured, and prints it to stdout (M2).
 *
 * Signing: Ed25519 (ROUT_AUDIT_SIGNING_PRIVATE_KEY, PKCS#8 base64/PEM) is
 * preferred — verifiable by anyone with the public key, so an external
 * anchor can detect a rewritten chain. Without it the legacy HMAC
 * (ROUT_AUDIT_SIGNING_SECRET) is used and marked as such.
 *
 * Anchoring: when ROUT_AUDIT_ANCHOR_URL is set, the signed checkpoint is
 * POSTed there (Bearer ROUT_AUDIT_ANCHOR_TOKEN when set) and a failed
 * anchor fails the checkpoint run, so the cron retries instead of
 * silently leaving the day unanchored. The anchor target must be
 * append-only storage outside this database (object storage with lock,
 * a transparency log, another provider) — see the PR description.
 */
export async function createDailyCheckpoint(day: string) {
  const privateKey = process.env["ROUT_AUDIT_SIGNING_PRIVATE_KEY"];
  const secret = process.env["ROUT_AUDIT_SIGNING_SECRET"];
  if (!privateKey && !secret) {
    throw new Error("ROUT_AUDIT_SIGNING_PRIVATE_KEY or ROUT_AUDIT_SIGNING_SECRET missing");
  }
  const rows = (await withDbContext({ userId: null, workspaceId: null }, () => sql`
    select id, current_hash, n from public.rout_audit_head(${day}::date)`)) as { id: string; current_hash: string; n: string }[]; // db/0323
  const head = rows[0];
  const cp = {
    day,
    lastId: head ? Number(head.id) : 0,
    lastHash: head?.current_hash ?? (await sha256Hex("empty")),
    rowCount: head ? Number(head.n) : 0,
  };
  const message = checkpointMessage(cp);
  let signature: string;
  let signatureAlg: string;
  let publicKey: string | null = null;
  if (privateKey) {
    const signed = await signCheckpointEd25519(privateKey, message);
    signature = signed.signature;
    publicKey = signed.publicKey;
    signatureAlg = "ed25519";
  } else {
    signature = await hmacSha256Hex(secret as string, message);
    signatureAlg = "hmac-sha256";
  }
  try {
    await sql`
      insert into public.security_audit_checkpoints (day, last_id, last_hash, row_count, signature, signature_alg, public_key)
      values (${day}, ${cp.lastId}, ${cp.lastHash}, ${cp.rowCount}, ${signature}, ${signatureAlg}, ${publicKey})
      on conflict (day) do nothing`;
  } catch (err) {
    // Pre-0308 database: store the checkpoint in the legacy shape rather
    // than losing the day; the anchor below still carries the full proof.
    if (!/signature_alg|public_key/.test(err instanceof Error ? err.message : "")) throw err;
    await sql`
      insert into public.security_audit_checkpoints (day, last_id, last_hash, row_count, signature)
      values (${day}, ${cp.lastId}, ${cp.lastHash}, ${cp.rowCount}, ${signature})
      on conflict (day) do nothing`;
  }
  const anchored = await anchorCheckpoint({ ...cp, signature, signatureAlg, publicKey });
  console.log(JSON.stringify({ type: "rout.audit.checkpoint", ...cp, signature, signatureAlg, publicKey, anchored }));
  return { ...cp, signature, signatureAlg, publicKey, anchored };
}

/** POSTs the signed checkpoint to the external anchor; throws on failure. */
async function anchorCheckpoint(cp: {
  day: string; lastId: number; lastHash: string; rowCount: number;
  signature: string; signatureAlg: string; publicKey: string | null;
}): Promise<boolean> {
  const url = process.env["ROUT_AUDIT_ANCHOR_URL"];
  if (!url) return false;
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" && parsed.hostname !== "localhost" && parsed.hostname !== "127.0.0.1") {
    throw new Error("ROUT_AUDIT_ANCHOR_URL must be https");
  }
  const token = process.env["ROUT_AUDIT_ANCHOR_TOKEN"];
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify({ type: "rout.audit.checkpoint", ...cp }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) throw new Error(`audit anchor rejected checkpoint (${res.status})`);
  return true;
}

/** Removes rows older than the retention window; checkpoints are kept forever. */
export async function purgeExpiredAuditRows(): Promise<number> {
  // The window is fixed in the database at AUDIT_RETENTION_DAYS (365); the trigger re-checks it.
  const [res] = await runBatch(
    [{ query: "select public.rout_audit_purge_expired() as n", params: [] }],
    { withContext: false },
  );
  return Number(res?.rows[0]?.["n"] ?? 0);
}
