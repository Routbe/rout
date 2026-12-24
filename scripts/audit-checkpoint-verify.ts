/**
 * Offline audit-checkpoint verifier (Ed25519 migration, verify-only side).
 *
 *   bun scripts/audit-checkpoint-verify.ts <checkpoint.json>
 *
 * The checkpoint JSON is one anchored/logged checkpoint
 * ({ day, lastId, lastHash, rowCount, signature, signatureAlg,
 * publicKey, keyId }) or a security_audit_checkpoints row exported as
 * JSON (snake_case fields are accepted too).
 *
 * Trust material comes from the OPERATOR's environment, never from the
 * app environment or bundle:
 *   ROUT_AUDIT_PINNED_PUBLIC_KEYS  comma-separated base64url Ed25519
 *                                 public keys pinned out of band
 *   ROUT_AUDIT_HMAC_VERIFY_SECRET  the legacy HMAC secret, held in
 *                                 verify-only custody outside the app
 *                                 since the Ed25519 cutover; it exists
 *                                 only so pre-migration checkpoints stay
 *                                 verifiable and must never be set on
 *                                 the app server (it could still forge
 *                                 legacy-shaped checkpoints).
 *
 * Exit 0 = signature valid under the pinned/custody material,
 * 1 = invalid or untrusted, 2 = usage/configuration error.
 * Secret values are never printed.
 */
import { readFileSync } from "node:fs";
import { verifyCheckpoint } from "../src/lib/audit-chain";

const path = process.argv[2];
if (!path) {
  console.error("usage: bun scripts/audit-checkpoint-verify.ts <checkpoint.json>");
  process.exit(2);
}

let raw: Record<string, unknown>;
try {
  raw = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
} catch (err) {
  console.error(`[audit-verify] cannot read checkpoint JSON: ${(err as Error).message}`);
  process.exit(2);
}

const str = (...names: string[]): string | null => {
  for (const n of names) if (typeof raw[n] === "string") return raw[n] as string;
  return null;
};
const num = (...names: string[]): number | null => {
  for (const n of names) {
    const v = raw[n];
    if (typeof v === "number" && Number.isSafeInteger(v)) return v;
    if (typeof v === "string" && /^\d+$/.test(v)) return Number(v);
  }
  return null;
};

const day = str("day");
const lastId = num("lastId", "last_id");
const lastHash = str("lastHash", "last_hash");
const rowCount = num("rowCount", "row_count");
const signature = str("signature");
const signatureAlg = str("signatureAlg", "signature_alg") ?? "hmac-sha256";
if (!day || lastId === null || !lastHash || rowCount === null || !signature) {
  console.error("[audit-verify] checkpoint JSON misses day/lastId/lastHash/rowCount/signature");
  process.exit(2);
}

const pinned = (process.env["ROUT_AUDIT_PINNED_PUBLIC_KEYS"] ?? "")
  .split(",")
  .map((k) => k.trim())
  .filter(Boolean);
const legacyHmacSecret = process.env["ROUT_AUDIT_HMAC_VERIFY_SECRET"] || null;
if (signatureAlg === "ed25519" && pinned.length === 0) {
  console.error("[audit-verify] ROUT_AUDIT_PINNED_PUBLIC_KEYS not set; an embedded public key alone is not trust");
  process.exit(2);
}
if (signatureAlg === "hmac-sha256" && !legacyHmacSecret) {
  console.error("[audit-verify] ROUT_AUDIT_HMAC_VERIFY_SECRET not set; legacy checkpoint cannot be verified");
  process.exit(2);
}

const ok = await verifyCheckpoint(
  {
    day,
    lastId,
    lastHash,
    rowCount,
    signature,
    signatureAlg,
    publicKey: str("publicKey", "public_key"),
    keyId: str("keyId", "key_id"),
  },
  { pinnedEd25519PublicKeys: pinned, legacyHmacSecret },
);
console.log(JSON.stringify({ type: "rout.audit.checkpoint.verify", day, signatureAlg, valid: ok }));
process.exit(ok ? 0 : 1);
