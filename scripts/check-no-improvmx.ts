// Regression gate: the retired third-party alias provider must never
// return — no env name, no API host, no code default, no UI copy.
//
// Scans the surfaces that could reintroduce it: application code
// (src/, worker/), scripts/, the env documentation/inventory, README and
// the mail desired-state register. Historical exit runbooks under
// docs/security/ and infra/mail/*.md are deliberately out of scope: they
// document the exit itself. The only allowed mentions inside scope are
// the exact allowlisted lines below — banned-host lists and negative
// tests proving the legacy value selects nothing. Anything else fails.
//
// Usage: bun scripts/check-no-improvmx.ts [root]   (root defaults to ".";
// the CI negative proof points it at a temp tree with a planted marker.)
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const root = process.argv[2] ?? ".";
const BANNED = /improvmx/i;

// Exact file + line-pattern allowlist, each with its reason. A line is
// allowed only when the whole trimmed line matches; new mentions in an
// allowlisted file still fail unless they match the same pattern.
const ALLOWLIST: { file: string; line: RegExp; why: string }[] = [
  {
    file: "src/emails/transport.ts",
    line: /^const FORBIDDEN_6A_HOST = .*improvmx\\\.com.*$/,
    why: "banned-host list for the own 6A transport",
  },
  {
    file: "src/emails/transport.test.ts",
    line: /"mx\.improvmx\.com"/,
    why: "negative test: banned 6A host is refused",
  },
  {
    file: "src/lib/mail/alias-provider.test.ts",
    line: /check-no-improvmx|selectAliasProvider\("improvmx"\)/,
    why: "negative test: legacy provider value is invalid",
  },
  {
    file: "src/lib/forwarding-hotfix.test.ts",
    line: /check-no-improvmx|process\.env\["IMPROVMX_API_KEY"\]|process\.env\["MAIL_ALIAS_PROVIDER"\] = "improvmx"/,
    why: "negative test: leftover legacy key/value selects nothing",
  },
  {
    file: "docs/env-inventory.json",
    line: /^"name": "IMPROVMX_API_KEY",$/,
    why: "dead-remove classification until the live bundle drops the name",
  },
  {
    file: "docs/ENV-INVENTORY.md",
    line: /dead-remove.*`IMPROVMX_API_KEY`|`IMPROVMX_API_KEY` is `dead-remove`|check-no-improvmx/,
    why: "dead-remove classification until the live bundle drops the name",
  },
];

const ROOTS = [
  "src",
  "worker",
  "scripts",
  "ENVIRONMENT.md",
  "README.md",
  "docs/env-inventory.json",
  "docs/ENV-INVENTORY.md",
  "infra/mail/domains.json",
];
const SELF = "scripts/check-no-improvmx.ts";

const hits: string[] = [];
let scanned = 0;

function scanFile(path: string) {
  const rel = relative(root, path).split("\\").join("/");
  if (rel === SELF) return;
  scanned += 1;
  const lines = readFileSync(path, "utf8").split("\n");
  lines.forEach((line, i) => {
    if (!BANNED.test(line)) return;
    const allowed = ALLOWLIST.some(
      (a) => a.file === rel && a.line.test(line.trim()),
    );
    if (!allowed) hits.push(`${rel}:${i + 1}: ${line.trim().slice(0, 160)}`);
  });
}

function walk(path: string) {
  let st;
  try {
    st = statSync(path);
  } catch {
    return; // optional root (e.g. planted-marker temp tree)
  }
  if (st.isDirectory()) {
    for (const entry of readdirSync(path)) walk(join(path, entry));
  } else if (/\.(ts|tsx|js|mjs|json|md)$/.test(path)) {
    scanFile(path);
  }
}

for (const r of ROOTS) walk(join(root, r));

if (hits.length > 0) {
  console.error(
    "Retired alias provider reference found (purge regression gate). " +
      "Remove it; do not extend the allowlist without a negative-test reason:",
  );
  for (const hit of hits) console.error(`  ${hit}`);
  process.exit(1);
}
console.log(`no-improvmx gate ok: ${scanned} files scanned, 0 banned references`);
