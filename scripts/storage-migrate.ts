// Scaleway -> Infomaniak object migration. DRY-RUN BY DEFAULT.
//
//   bun scripts/storage-migrate.ts --kind client [--state file.jsonl]
//   STORAGE_MIGRATE_CONFIRM=yes bun scripts/storage-migrate.ts --kind client --execute
//
// Rules (src/lib/storage/migration.ts): checksum-idempotent, resumable
// via the state file, conflicts never overwritten, source never
// deleted, every destination object envelope-encrypted with an OpenBao
// Transit-wrapped DEK and verified after write. Executing requires
// BOTH --execute and STORAGE_MIGRATE_CONFIRM=yes; anything else is a
// read-only plan. No real data moves from CI or from this PR.
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { AwsClient } from "aws4fetch";
import { encryptObject, sha256Hex } from "../src/lib/storage/envelope";
import { runMigration, type MigrationDest, type MigrationSource } from "../src/lib/storage/migration";
import { resolveBucket, resolveStorageConfig, type BucketKind } from "../src/lib/storage/s3.server";
import { openBaoTransitClient } from "../src/lib/storage/transit-client.server";

const args = process.argv.slice(2);
const arg = (name: string) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const kind = (arg("--kind") ?? "client") as BucketKind;
if (!["client", "internal", "default"].includes(kind)) {
  console.error("--kind must be client, internal or default");
  process.exit(2);
}
const execute = args.includes("--execute") && process.env["STORAGE_MIGRATE_CONFIRM"] === "yes";
const stateFile = arg("--state") ?? `storage-migrate-${kind}.jsonl`;

const sourceCfg = resolveStorageConfig({ ...process.env, STORAGE_PROVIDER: "scaleway" });
const sourceBucket = resolveBucket({ ...process.env, STORAGE_PROVIDER: "legacy" }, kind);
const destCfg = resolveStorageConfig({ ...process.env, STORAGE_PROVIDER: "infomaniak" });
const destBucket = resolveBucket({ ...process.env, STORAGE_PROVIDER: "infomaniak" }, kind);
if (!sourceCfg || !sourceBucket) { console.error("source (Scaleway) storage not configured"); process.exit(2); }
if (!destCfg || !destBucket) {
  console.error("destination (Infomaniak + OpenBao Transit) not configured; refusing");
  process.exit(2);
}

const encodeKey = (key: string) => key.split("/").map(encodeURIComponent).join("/");
function client(cfg: typeof sourceCfg) {
  return new AwsClient({
    accessKeyId: cfg.accessKeyId, secretAccessKey: cfg.secretAccessKey,
    region: cfg.region, service: "s3",
  });
}
const srcClient = client(sourceCfg);
const dstClient = client(destCfg);

const source: MigrationSource = {
  async list() {
    const out: { key: string; size: number }[] = [];
    let token: string | undefined;
    do {
      const url = new URL(`${sourceCfg.endpoint}/${sourceBucket}`);
      url.searchParams.set("list-type", "2");
      if (token) url.searchParams.set("continuation-token", token);
      const res = await srcClient.fetch(url.toString());
      if (!res.ok) throw new Error(`source list failed (${res.status})`);
      const xml = await res.text();
      for (const m of xml.matchAll(/<Contents><Key>([^<]+)<\/Key>[\s\S]*?<Size>(\d+)<\/Size>/g)) {
        const key = m[1]!.replace(/&(amp|lt|gt|quot|apos);/g,
          (_, e: string) => ({ amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" })[e]!);
        out.push({ key, size: Number(m[2]) });
      }
      token = /<NextContinuationToken>([^<]+)<\/NextContinuationToken>/.exec(xml)?.[1];
    } while (token);
    return out;
  },
  async get(key) {
    const res = await srcClient.fetch(`${sourceCfg.endpoint}/${sourceBucket}/${encodeKey(key)}`);
    if (!res.ok) throw new Error(`source get failed (${res.status})`);
    return new Uint8Array(await res.arrayBuffer());
  },
};

const dest: MigrationDest = {
  async head(key) {
    const res = await dstClient.fetch(`${destCfg.endpoint}/${destBucket}/${encodeKey(key)}`, { method: "HEAD" });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`dest head failed (${res.status})`);
    return {
      sha256: res.headers.get("x-amz-meta-rout-sha256"),
      size: Number(res.headers.get("content-length") ?? 0),
    };
  },
  async put(key, bytes, sha256) {
    // Bytes arrive envelope-encrypted via transform; metadata is attached
    // there through the pending-metadata map below.
    const meta = pendingMeta.get(key);
    if (!meta || meta["rout-sha256"] !== sha256) throw new Error("envelope metadata missing for put");
    const headers: Record<string, string> = {
      "content-type": "application/octet-stream",
      "content-length": String(bytes.byteLength),
      "cache-control": "private, no-store",
    };
    for (const [k, v] of Object.entries(meta)) headers[`x-amz-meta-${k}`] = v;
    const res = await dstClient.fetch(`${destCfg.endpoint}/${destBucket}/${encodeKey(key)}`, {
      method: "PUT", headers, body: bytes as BodyInit,
    });
    if (!res.ok) throw new Error(`dest put failed (${res.status})`);
    pendingMeta.delete(key);
  },
};

const pendingMeta = new Map<string, Record<string, string>>();
const transit = openBaoTransitClient();

const resumeVerified = new Set<string>();
if (existsSync(stateFile)) {
  for (const line of readFileSync(stateFile, "utf8").split("\n")) {
    if (!line.trim()) continue;
    try {
      const row = JSON.parse(line) as { key?: string };
      if (row.key) resumeVerified.add(row.key);
    } catch { /* torn last line after interruption: ignore, re-verify */ }
  }
}

const report = await runMigration(source, dest, {
  dryRun: !execute,
  resumeVerified,
  sha256: sha256Hex,
  transform: async (key, plaintext) => {
    const sealed = await encryptObject(transit, kind, key, plaintext, "application/octet-stream");
    pendingMeta.set(key, { ...sealed.metadata });
    return sealed.ciphertext;
  },
  onVerified: (key, sha256) => {
    if (execute) appendFileSync(stateFile, JSON.stringify({ key, sha256, at: new Date().toISOString() }) + "\n");
  },
});

console.log(JSON.stringify({
  kind, dryRun: report.dryRun, total: report.total,
  copied: report.copied.length, skipped: report.skipped.length,
  plannedCopies: report.plannedCopies.length,
  conflicts: report.conflicts, failed: report.failed,
}, null, 2));
if (report.conflicts.length || report.failed.length) process.exit(1);
