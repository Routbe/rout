/**
 * Idempotent, checksum-verified object migration core (Scaleway ->
 * Infomaniak). Pure orchestration over injected stores: the script in
 * scripts/storage-migrate.ts wires real S3 clients; tests wire fakes.
 *
 * Safety rules:
 *   - Dry-run is the default and performs zero writes.
 *   - A destination object whose recorded plaintext SHA-256 matches the
 *     source is skipped (resume after interruption is a re-run).
 *   - A destination object with a different checksum is a conflict and
 *     is never overwritten unless allowOverwrite is explicitly set.
 *   - Source objects are never deleted by migration; decommissioning
 *     the old provider is a separate, later decision.
 *   - Every copied object is verified after write (destination checksum
 *     metadata must equal the source plaintext checksum).
 */

export interface ListedObject { key: string; size: number }
export interface DestHead { sha256: string | null; size: number }

export interface MigrationSource {
  list(): Promise<ListedObject[]>;
  get(key: string): Promise<Uint8Array>;
}
export interface MigrationDest {
  head(key: string): Promise<DestHead | null>;
  /** Writes already-transformed bytes with plaintext checksum metadata. */
  put(key: string, bytes: Uint8Array, sha256: string): Promise<void>;
}

export interface MigrationOptions {
  dryRun?: boolean;
  allowOverwrite?: boolean;
  concurrency?: number;
  /** Keys already verified in a previous run (resume state). */
  resumeVerified?: ReadonlySet<string>;
  /** Transform before write (envelope encryption in the real script). */
  transform?: (key: string, plaintext: Uint8Array) => Promise<Uint8Array>;
  onVerified?: (key: string, sha256: string) => void;
  sha256: (bytes: Uint8Array) => Promise<string>;
}

export interface MigrationReport {
  dryRun: boolean;
  total: number;
  copied: string[];
  skipped: string[];
  conflicts: { key: string; reason: string }[];
  failed: { key: string; reason: string }[];
  plannedCopies: string[];
}

export async function runMigration(
  source: MigrationSource,
  dest: MigrationDest,
  opts: MigrationOptions,
): Promise<MigrationReport> {
  const dryRun = opts.dryRun !== false;
  const report: MigrationReport = {
    dryRun, total: 0, copied: [], skipped: [], conflicts: [], failed: [], plannedCopies: [],
  };
  const objects = [...(await source.list())].sort((a, b) => a.key.localeCompare(b.key));
  report.total = objects.length;
  const concurrency = Math.max(1, Math.min(opts.concurrency ?? 4, 16));
  let index = 0;

  async function worker() {
    while (index < objects.length) {
      const obj = objects[index++]!;
      try {
        if (opts.resumeVerified?.has(obj.key)) { report.skipped.push(obj.key); continue; }
        const existing = await dest.head(obj.key);
        // Source bytes are needed for the checksum even in dry-run:
        // planning on names/sizes alone cannot prove idempotence.
        const plaintext = await source.get(obj.key);
        const sha = await opts.sha256(plaintext);
        if (existing && existing.sha256 === sha) {
          report.skipped.push(obj.key);
          opts.onVerified?.(obj.key, sha);
          continue;
        }
        if (existing && !opts.allowOverwrite) {
          report.conflicts.push({ key: obj.key, reason: "destination exists with different checksum" });
          continue;
        }
        if (dryRun) { report.plannedCopies.push(obj.key); continue; }
        const bytes = opts.transform ? await opts.transform(obj.key, plaintext) : plaintext;
        await dest.put(obj.key, bytes, sha);
        const after = await dest.head(obj.key);
        if (!after || after.sha256 !== sha) {
          report.failed.push({ key: obj.key, reason: "post-write verification failed" });
          continue;
        }
        report.copied.push(obj.key);
        opts.onVerified?.(obj.key, sha);
      } catch (error) {
        report.failed.push({ key: obj.key, reason: error instanceof Error ? error.message : "unknown" });
      }
    }
  }
  await Promise.all(Array.from({ length: concurrency }, worker));
  for (const list of [report.copied, report.skipped, report.plannedCopies]) list.sort();
  report.conflicts.sort((a, b) => a.key.localeCompare(b.key));
  report.failed.sort((a, b) => a.key.localeCompare(b.key));
  return report;
}
