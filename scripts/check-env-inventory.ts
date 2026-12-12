// Fails when code reads an env var that is not classified in
// docs/env-inventory.json. Names only; never reads values.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const inventory = JSON.parse(readFileSync("docs/env-inventory.json", "utf8")) as {
  variables: { name: string; class: string }[];
};
const classified = new Set(inventory.variables.map((v) => v.name));

const patterns = [
  /process\.env\.([A-Z][A-Z0-9_]*)/g,
  /process\.env\[["']([A-Z][A-Z0-9_]*)["']\]/g,
  /import\.meta\.env\.([A-Z][A-Z0-9_]*)/g,
  /\benv\(["']([A-Z][A-Z0-9_]*)["']\)/g,
  /\benv\[["']([A-Z][A-Z0-9_]*)["']\]/g,
];

const found = new Map<string, string>();
function walk(dir: string) {
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) walk(path);
    else if (/\.(ts|tsx|js|mjs)$/.test(entry)) {
      const text = readFileSync(path, "utf8");
      for (const pattern of patterns)
        for (const match of text.matchAll(pattern))
          if (!found.has(match[1])) found.set(match[1], path);
    }
  }
}
for (const root of ["src", "worker", "scripts"]) walk(root);

const unclassified = [...found].filter(([name]) => !classified.has(name));
if (unclassified.length > 0) {
  console.error("Unclassified env vars (add to docs/env-inventory.json):");
  for (const [name, path] of unclassified) console.error(`  ${name}  (${path})`);
  process.exit(1);
}
console.log(
  `env inventory ok: ${found.size} code env names, ${classified.size} classified`,
);
