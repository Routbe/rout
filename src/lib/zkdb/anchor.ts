/**
 * Out-of-band Merkle anchoring of the Postgres audit chain (CEILING-4).
 *
 * Periodically (systemd timer / cron, outside the request path) the
 * worker reads:
 *   - the global security-audit head (db/0127 chain, db/0308 hash v2):
 *     last id, head hash, row count for the day;
 *   - every per-user disclosure head (db/0150 `users.latest_audit_hash`),
 *     hashes only, sorted by hash — no user ids leave the database.
 * It commits both into one canonical anchor entry and appends it to the
 * C2SP tlog-tiles transparency log. After that, rewriting either chain
 * in Postgres (including restoring a doctored backup) no longer matches
 * the public log: the anchor is the external witness the hash chain
 * alone cannot be.
 *
 * Entry encoding follows the transparency log's canonical form
 * (`rout-anchor/v1`, type line, `key=value` lines in fixed order, no
 * free-text field). NOTE: the log's entry allowlist must gain the
 * `audit-chain-head` type before this worker can append to the real log;
 * until then the append port fails closed and nothing is recorded as
 * anchored. Encoding a different type to sneak past the allowlist would
 * be a lie in a public log, so this module does not do that.
 *
 * Idempotency: the same (day, head, disclosure root) produces the same
 * entry hash; re-running records nothing new and appends nothing new
 * once recorded. A head that moves backwards versus the latest anchor
 * refuses (that is exactly the rewrite this exists to catch).
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { ZkUnavailableError, type ZkAnchorRow, type ZkDbPort } from "./port";

const enc = new TextEncoder();
const HEX64_RE = /^[0-9a-f]{64}$/;
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex: string): Uint8Array {
  if (!HEX64_RE.test(hex)) throw new ZkUnavailableError();
  return Uint8Array.from({ length: 32 }, (_, i) => Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16));
}

/** RFC 6962 leaf/node hashing, matching the tlog-tiles engine. */
function leafHash(entry: Uint8Array): Uint8Array {
  const buf = new Uint8Array(1 + entry.length);
  buf[0] = 0x00;
  buf.set(entry, 1);
  return sha256(buf);
}
function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  const buf = new Uint8Array(1 + left.length + right.length);
  buf[0] = 0x01;
  buf.set(left, 1);
  buf.set(right, 1 + left.length);
  return sha256(buf);
}

/** Merkle root over leaf hashes (RFC 6962 split at largest power of two). */
export function merkleRoot(leafHashes: readonly Uint8Array[]): Uint8Array {
  if (leafHashes.length === 0) return sha256(new Uint8Array(0));
  if (leafHashes.length === 1) return leafHashes[0]!;
  let split = 1;
  while (split * 2 < leafHashes.length) split *= 2;
  return nodeHash(merkleRoot(leafHashes.slice(0, split)), merkleRoot(leafHashes.slice(split)));
}

/**
 * Root over the per-user disclosure heads. Leaves are the head hashes
 * themselves (already SHA-256 commitments); sorting by hash makes the
 * root a function of the set, not of row order or user ids.
 */
export function disclosureHeadsRoot(heads: readonly string[]): string {
  const sorted = [...heads].sort();
  return toHex(merkleRoot(sorted.map((h) => leafHash(fromHex(h)))));
}

export interface AuditAnchorEntry {
  day: string;
  lastId: number;
  lastHash: string;
  rowCount: number;
  disclosureRoot: string;
}

export function encodeAuditAnchorEntry(entry: AuditAnchorEntry): Uint8Array {
  if (!DAY_RE.test(entry.day)) throw new ZkUnavailableError();
  if (!Number.isSafeInteger(entry.lastId) || entry.lastId < 0) throw new ZkUnavailableError();
  if (!Number.isSafeInteger(entry.rowCount) || entry.rowCount < 0) throw new ZkUnavailableError();
  if (!HEX64_RE.test(entry.lastHash) || !HEX64_RE.test(entry.disclosureRoot)) {
    throw new ZkUnavailableError();
  }
  const lines = [
    "rout-anchor/v1",
    "audit-chain-head",
    `day=${entry.day}`,
    `lastId=${entry.lastId}`,
    `lastHash=sha256:${entry.lastHash}`,
    `rowCount=${entry.rowCount}`,
    `disclosureRoot=sha256:${entry.disclosureRoot}`,
  ];
  return enc.encode(lines.join("\n") + "\n");
}

export function auditAnchorEntryHash(entry: AuditAnchorEntry): string {
  return toHex(leafHash(encodeAuditAnchorEntry(entry)));
}

/** Append port into the transparency log; returns the leaf index. */
export interface TlogAppendPort {
  append(entry: Uint8Array): Promise<{ index: number }>;
}

export type AnchorOutcome =
  | { outcome: "anchored"; row: ZkAnchorRow }
  | { outcome: "already-anchored"; row: ZkAnchorRow };

/**
 * One worker run for `day`. Appends first, records second: a crash
 * between the two re-appends the identical entry next run (the log is
 * append-only; a duplicate leaf is visible and harmless), while the
 * reverse order could record an anchor that never reached the log.
 */
export async function runAuditAnchor(
  db: ZkDbPort,
  tlog: TlogAppendPort,
  day: string,
): Promise<AnchorOutcome> {
  if (!DAY_RE.test(day)) throw new ZkUnavailableError();
  const head = await db.auditHead(day);
  const root = disclosureHeadsRoot(await db.disclosureHeads());
  const entry: AuditAnchorEntry = {
    day,
    lastId: head.lastId,
    lastHash: head.lastHash,
    rowCount: head.rowCount,
    disclosureRoot: root,
  };
  const entryHash = auditAnchorEntryHash(entry);

  const latest = await db.latestAnchor();
  if (latest) {
    if (latest.entryHash === entryHash) return { outcome: "already-anchored", row: latest };
    if (head.lastId < latest.lastId) {
      // Chain head moved backwards: refuse to anchor a rewrite.
      throw new ZkUnavailableError();
    }
  }

  const { index } = await tlog.append(encodeAuditAnchorEntry(entry));
  if (!Number.isSafeInteger(index) || index < 0) throw new ZkUnavailableError();
  const row: ZkAnchorRow = {
    day,
    lastId: head.lastId,
    lastHash: head.lastHash,
    disclosureRoot: root,
    entryHash,
    tlogIndex: index,
  };
  await db.recordAnchor(row);
  return { outcome: "anchored", row };
}
