#!/usr/bin/env bun
/**
 * CI bundle leak gate: scan the built dist/ of a pinned app-mode build
 * for admin-only markers (public build) or cron markers (admin build).
 * See scripts/bundle-leak-gate.ts for the marker contract.
 *
 *   bun scripts/check-bundle-leak.ts --mode public --dist dist
 *
 * Exit 0: zero markers in the real build output.
 * Exit 1: at least one marker found (each printed with its file).
 * Exit 2: usage error or missing/empty bundle (fail closed, never pass).
 */
import { scanBundle, type BundleMode } from "./bundle-leak-gate";

const args = process.argv.slice(2);
const value = (flag: string) => {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : undefined;
};
const mode = value("--mode");
const dist = value("--dist") ?? "dist";
if (mode !== "public" && mode !== "admin") {
  console.error("usage: bun scripts/check-bundle-leak.ts --mode public|admin [--dist dist]");
  process.exit(2);
}
try {
  const scan = scanBundle(dist, mode as BundleMode);
  if (scan.findings.length > 0) {
    for (const f of scan.findings) console.error(`LEAK [${f.category}] ${f.marker} in ${f.file}`);
    console.error(
      `\nbundle leak gate (${mode}): ${scan.findings.length} forbidden marker(s) in ${scan.filesScanned} files (${scan.bytesScanned} bytes) under ${dist}/`,
    );
    process.exit(1);
  }
  console.log(
    `OK bundle leak gate (${mode}): zero forbidden markers in ${scan.filesScanned} files (${scan.bytesScanned} bytes) under ${dist}/`,
  );
} catch (error) {
  console.error(`bundle leak gate (${mode}): ${(error as Error).message}`);
  process.exit(2);
}
