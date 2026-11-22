import { readFileSync } from "node:fs";
import { Glob } from "bun";
import { brandTitle } from "./src/lib/page-title";
import { fitDescription, TITLE_LIMITS, DESCRIPTION_LIMITS } from "./src/lib/seo/metadata-guard";
let bad = 0;
for (const f of new Glob("src/content/**/*.mdx").scanSync("/dev-server")) {
  const s = readFileSync(`/dev-server/${f}`, "utf8");
  const fm = /^---\n([\s\S]*?)\n---/.exec(s)?.[1] ?? "";
  const get = (k: string) => { const m = new RegExp(`^${k}:\\s*(".*")\\s*$`, "m").exec(fm); return m ? JSON.parse(m[1]!) as string : undefined; };
  const raw = get("seo_title") ?? `${get("title")} — ROUT`;
  const desc = get("seo_description") ?? get("description") ?? "";
  const t = brandTitle(raw); const d = fitDescription(desc);
  const issues: string[] = [];
  if (t !== raw && get("seo_title")) issues.push(`runtime title differs: "${t}"`);
  if (t.length < TITLE_LIMITS.min || t.length > TITLE_LIMITS.max) issues.push(`title ${t.length}: ${t}`);
  if (!t.endsWith(" | ROUT")) issues.push(`title suffix: ${t}`);
  if (desc.length < DESCRIPTION_LIMITS.min || desc.length > DESCRIPTION_LIMITS.max) issues.push(`desc ${desc.length}`);
  if (d !== desc) issues.push("runtime desc differs");
  if (issues.length) { bad++; console.log(f, "\n   ", issues.join("\n    ")); }
}
console.log("bad", bad);
