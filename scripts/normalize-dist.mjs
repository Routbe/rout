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
 *  3. The same manifest lists its entries in filesystem walk order,
 *     which differs between clean build containers (measured in CI:
 *     identical size, shuffled keys). Entries are sorted by path.
 * Rewrite the stamps to SOURCE_DATE_EPOCH (commit time in CI/Docker,
 * epoch 0 when unset) and sort the manifest so the bytes depend only
 * on the source. Fail-closed: a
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
// The bundler's section terminator changed with vite 8.4.2: older
// bundles end the segment with `//#endregion`, newer ones start the
// next Nitro virtual module directly. Accept exactly those two.
const endMarkers =
  segmentStart === -1
    ? []
    : ["//#endregion", "// #nitro/virtual/public-assets-node"]
        .map((marker) => bundle.indexOf(marker, segmentStart))
        .filter((index) => index !== -1);
const segmentEnd = endMarkers.length ? Math.min(...endMarkers) : -1;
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

// 3. Sort the manifest entries by path (codepoint order). The segment
// shape is exact: a header line, the assignment line, then per entry a
// `\t"<path>": {` line, inner `\t\t...` lines and a `\t}`/`\t},` line,
// then `};`. Anything else is a shape change and fails closed.
const lines = segment.split("\n");
const header = lines.slice(0, 2);
const footer = lines.slice(-2);
if (header[1] !== "var public_assets_data_default = {" || footer[0] !== "};" || footer[1] !== "") {
  console.error(`normalize-dist: unexpected public-assets segment shape in ${bundlePath}`);
  process.exit(1);
}
const entries = [];
let current = null;
for (const line of lines.slice(2, -2)) {
  if (line.startsWith('\t"')) {
    if (current) {
      console.error(`normalize-dist: unterminated manifest entry in ${bundlePath}`);
      process.exit(1);
    }
    const match = /^\t("(?:[^"\\]|\\.)*"): \{$/.exec(line);
    if (!match) {
      console.error(`normalize-dist: unexpected manifest entry line: ${line}`);
      process.exit(1);
    }
    current = { key: JSON.parse(match[1]), lines: [line] };
  } else if (line === "\t}" || line === "\t},") {
    if (!current) {
      console.error(`normalize-dist: manifest entry close without open in ${bundlePath}`);
      process.exit(1);
    }
    current.lines.push("\t}");
    entries.push(current);
    current = null;
  } else if (current && line.startsWith("\t\t")) {
    current.lines.push(line);
  } else {
    console.error(`normalize-dist: unexpected manifest line: ${line}`);
    process.exit(1);
  }
}
if (current || entries.length !== rewrites) {
  console.error(
    `normalize-dist: manifest entries ${entries.length} != mtime rewrites ${rewrites} in ${bundlePath}`,
  );
  process.exit(1);
}
entries.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
const sortedSegment = [
  ...header,
  ...entries.flatMap((entry, index) => [
    ...entry.lines.slice(0, -1),
    index === entries.length - 1 ? "\t}" : "\t},",
  ]),
  "};",
  "",
].join("\n");
writeFileSync(bundlePath, bundle.slice(0, segmentStart) + sortedSegment + bundle.slice(segmentEnd));
console.log(
  `normalize-dist: ${bundlePath} ${rewrites} asset mtimes -> ${iso}, ${entries.length} manifest entries sorted`,
);
