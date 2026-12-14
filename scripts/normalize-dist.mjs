#!/usr/bin/env node
/**
 * Reproducible-build normalization for the self-host dist/.
 *
 * Measured nondeterminism (2 of 3109 dist files differed between two
 * otherwise identical builds):
 *  1. Nitro stamps dist/nitro.json with the wall-clock build date and
 *     ignores SOURCE_DATE_EPOCH.
 *  2. Nitro's public-asset manifest in dist/server/index.mjs embeds the
 *     mtime of every copied public asset (the moment the build wrote it).
 *     The etags beside them are content hashes and already deterministic.
 * Rewrite both to SOURCE_DATE_EPOCH (commit time in CI/Docker, epoch 0
 * when unset) so the bytes depend only on the source. Fail-closed: a
 * missing file, field, manifest segment or zero rewrites is an error,
 * never a silent skip — a Nitro upgrade that changes the shape must be
 * noticed here, not by a diverging image digest.
 */
import { readFileSync, writeFileSync } from "node:fs";

const epoch = Number(process.env.SOURCE_DATE_EPOCH ?? "0");
if (!Number.isInteger(epoch) || epoch < 0) {
  console.error(
    `normalize-dist: SOURCE_DATE_EPOCH must be a non-negative integer, got ${process.env.SOURCE_DATE_EPOCH}`,
  );
  process.exit(1);
}
const iso = new Date(epoch * 1000).toISOString();

function read(path) {
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    console.error(`normalize-dist: cannot read ${path}: ${error.message}`);
    process.exit(1);
  }
}

// 1. dist/nitro.json build date.
const nitroPath = process.argv[2] ?? "dist/nitro.json";
let nitro;
try {
  nitro = JSON.parse(read(nitroPath));
} catch (error) {
  console.error(`normalize-dist: ${nitroPath} is not JSON: ${error.message}`);
  process.exit(1);
}
if (typeof nitro.date !== "string") {
  console.error(`normalize-dist: ${nitroPath} has no string "date" field to normalize`);
  process.exit(1);
}
nitro.date = iso;
writeFileSync(nitroPath, `${JSON.stringify(nitro, null, 2)}\n`);
console.log(`normalize-dist: ${nitroPath} date -> ${iso}`);

// 2. Public-asset manifest mtimes in the server bundle, scoped to the
// Nitro virtual-module segment so application data is never rewritten.
const bundlePath = process.argv[3] ?? "dist/server/index.mjs";
const bundle = read(bundlePath);
const segmentStart = bundle.indexOf("#nitro/virtual/public-assets-data");
const segmentEnd = segmentStart === -1 ? -1 : bundle.indexOf("//#endregion", segmentStart);
if (segmentStart === -1 || segmentEnd === -1) {
  console.error(`normalize-dist: public-assets-data segment not found in ${bundlePath}`);
  process.exit(1);
}
let rewrites = 0;
const segment = bundle.slice(segmentStart, segmentEnd).replace(/"mtime": "[^"]+"/g, () => {
  rewrites++;
  return `"mtime": "${iso}"`;
});
if (rewrites === 0) {
  console.error(`normalize-dist: no asset mtimes found in ${bundlePath} manifest segment`);
  process.exit(1);
}
writeFileSync(bundlePath, bundle.slice(0, segmentStart) + segment + bundle.slice(segmentEnd));
console.log(`normalize-dist: ${bundlePath} ${rewrites} asset mtimes -> ${iso}`);
