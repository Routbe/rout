#!/usr/bin/env python3
"""Split-drain recount (Track D) - ROUT / Delplanche.
Classifier = WP3 rules (48h playbook) + batch-1 overrides + src/shared rule.
Counts static+dynamic import edges, type-only excluded. Exit 1 if
admin->os+web-public exceeds --max (ratchet, never rises)."""
import argparse, json, re, subprocess, sys
from collections import Counter, defaultdict
from pathlib import Path
OVERRIDES = {
 "src/lib/app-mode.ts": ("rout-os","APP_MODE resolver; split point B, stays os until entrypoints split"),
 "src/lib/app-mode-routes.ts": ("rout-os","APP_MODE route table; os"),
 "src/routeTree.gen.ts": ("delete-review","generated; regenerate per repo, never hand-carry"),
 "src/lib/db-types.gen.ts": ("delete-review","generated; regenerate from schema per repo"),
 "bun.lock": ("delete-review","lockfile regenerated per repo after split"),
 "worker/bun.lock": ("delete-review","lockfile regenerated per repo after split"),
 "src/lib/safe-fetch.server.ts": ("rout-connectors","SSRF-guarded outbound fetch = connector egress boundary"),
 "src/lib/safe-fetch.test.ts": ("rout-connectors","tests follow code"),
 "src/lib/url-validation.ts": ("rout-connectors","outbound URL validation = connector egress"),
 "src/emails/send.server.ts": ("rout-mail","transactional send path moves behind mail IPC"),
 "src/lib/auth-email-templates.ts": ("rout-mail","mail templates; auth triggers via IPC only"),
 "Caddyfile": ("rout-ops","edge config"),
 "src/server.ts": ("rout-os","os entrypoint (admin gets own entrypoint)"),
 "src/start.ts": ("rout-os","os entrypoint"),
 "src/router.tsx": ("rout-os","os router (admin/web-public get own)"),
}
CONNECTOR_WORDS = re.compile(r"(integrations?|webhooks?|brevo|stripe|bunq|sepa|telegram|spotify|steam|snapchat|mastodon|bluesky|lastfm|youtube|duolingo|atproto|fediverse|indexnow|altcha|didit|kyc|phone|sms|oauth.*provider|social-(verify|links|feed|grid|icons)|presence|omni-(ingest|webhook|upload|media|parser|catalog|realtime|enqueue)|banking|payments?|checkout|donations?|tip|gift-cards?|newsletter|subscribers|mcp)", re.I)
# careful: generic words above only applied in lib/routes/components contexts below

def classify(p: str):
    if p in OVERRIDES:
        t, why = OVERRIDES[p]; return t, "OVERRIDE", why
    low = p.lower(); name = p.rsplit("/",1)[-1].lower()
    # delete-review: generated / archived / pending dumps
    if p.startswith("db-archive/") or "/__generated__/" in p or name.endswith(".gen.ts"):
        return "delete-review","R-DEL-GEN","generated/archived; regenerate or drop after review"
    if p.startswith("db-pending/"):
        return "delete-review","R-DEL-PENDING","unapplied migration dump; owner review before any repo carries it"
    # spec: formal, specs, adr, threat model, architecture docs (0 code)
    if p.startswith(("formal/","specs/","docs/adr/")) or p in ("THREAT_MODEL.md","ARCHITECTURE.md","SECURITY.md","CONTRIBUTING.md","roadmap.md"):
        return "rout-spec","R-SPEC","spec/formal/ADR, 0 runtime code"
    if p.startswith("docs/"):
        return "rout-spec","R-SPEC-DOCS","docs; move with spec, prune screenshots in review" if "screenshots" not in p else "docs screenshots: spec, prune in review"
    # mail infra before generic ops
    if p.startswith(("infra/mail/","infra/apex-mail/")) or "stalwart" in low or name in ("apex-mail.yml","mail-stalwart.yml","mail-ipc-schemas.yml","tla-mail-6a.yml"):
        return "rout-mail","R-MAIL-INFRA","mail infra (Stalwart/relay/DNS-desired)"
    if p.startswith("src/emails/") or p.startswith(("src/lib/mail/","src/lib/email/")) or re.match(r"src/lib/(email|mail|forwarding|alias|site-mail|verification-mail|workspace-mails|subdomain-claim-mails)", low):
        return "rout-mail","R-MAIL-CODE","mail code/templates/forwarding"
    if re.search(r"(newsletter|broadcast)", low) and p.startswith("src/"):
        return "rout-post","R-POST-NEWSLETTER","newsletter/broadcast = rout-post (signed opt-in, RFC8058)"
    # post: subscribers/unsubscribe
    if re.search(r"(subscribers|unsubscribe)", low) and p.startswith(("src/","db/")):
        return "rout-post","R-POST","subscriber/unsubscribe surface"
    # admin: strongest signal first
    if (p.startswith(("src/components/admin/","src/components/shells/AdminAppShell","deploy/openbao/policies/rout-admin","infra/host/nftables/admin"))
        or re.match(r"src/routes/_authenticated/admin(\.|$)", p)
        or re.match(r"src/components/imported-pages/Admin", p)
        or re.match(r"src/lib/admin[-./]", low) or re.match(r"src/lib/[^/]*-admin\.", low)
        or p in ("src/types/admin.ts","deploy/systemd/rout-admin.service","infra/rehearsal/rout-admin.service","infra/single-sovereign/env/rout-admin.env.example")
        or re.search(r"(admin|bootstrap-admin|platform_admin|admin_roles|admin_permissions|admin_bootstrap)", name) and p.startswith("db/")
        or "api_.admin." in p or "api_.audit.revert" in p):
        return "rout-admin","R-ADMIN","admin-only surface; mTLS+FIDO2, own DB role, 0 vault keys"
    # tcb: pure crypto / wasm / crates / parser sandbox / verify tools
    if p.startswith(("crates/","wasm/","tools/parser-sandbox/","tools/rout-verify/")):
        return "rout-tcb","R-TCB-CRATE","pure Rust/wasm crypto or verifier (core_candidate)"
    if re.match(r"src/lib/(crypto|crypto-core|crypto-enclave|kek|pq|e2ee|zkdb|pow|pow-wasm|age|secure|transparency|protocol|sign)/", low) or re.match(r"src/lib/(dual-secret|audit-chain|genesis-stamp)", low):
        return "rout-tcb","R-TCB-LIB","crypto/signing/transparency primitive (core_candidate)"
    # ops: infra/deploy/ci/scripts/tools/worker host
    if p.startswith((".github/","infra/","deploy/","scripts/","tools/","patches/")) or p in ("Dockerfile","Dockerfile.hermetic","Dockerfile.hermetic.dockerignore","docker-compose.yml",".dockerignore",".gitignore",".gitleaksignore",".prettierrc",".prettierignore","eslint.config.js","bunfig.toml","components.json","tsconfig.json","vite.config.ts","vitest.config.ts","package.json","ENVIRONMENT.md","AGENTS.md","README.md","LICENSE"):
        return "rout-ops","R-OPS","infra/CI/build/host; LICENSE/README replicated per repo at cut"
    if p.startswith("worker/"):
        return "rout-os","R-OS-WORKER","render/queue worker = os runtime (sandboxed child)"
    # web-public: static marketing/content/locales/public assets, press/about routes
    if p.startswith(("public/","src/content/","src/locales/","src/assets/")) or re.match(r"src/routes/(about|press|legal|pricing|features|solutions|compare|guide|info|dev|support|safety|ecosystem|manifesto|sovereignty|open-source|platform|brand|usernames|anonymous-questions|ai-agents|custom-badges|rout-card)", low) or p.startswith(("src/components/press/","src/components/home/","src/lib/press/","src/lib/seo/")) or re.match(r"src/lib/(legal-|seo|sitemap|site\.|brand\.|demo-profiles|privacy-pillars)", low):
        return "rout-web-public","R-WEB","static cookie/secret-free public site"
    # connectors: external provider integrations / webhook transport / egress
    if p.startswith(("src/lib/integrations/","src/lib/webhooks/","src/lib/brevo/","src/lib/kyc/","src/lib/phone/","src/components/integrations/")) or (p.startswith(("src/lib/","src/routes/","src/components/")) and CONNECTOR_WORDS.search(name) and not re.search(r"(oauth|auth)", name)):
        return "rout-connectors","R-CONN","external provider/webhook/egress; per-connector secret isolation"
    if p.startswith("db/") and CONNECTOR_WORDS.search(name):
        return "rout-connectors","R-CONN-DB","connector tables"
    if p.startswith("db/") and re.search(r"(email|mail|forwarding|alias)", name):
        return "rout-mail","R-MAIL-DB","mail tables"
    # os default: identity core, auth, oauth provider, wallet, booking, profile, studio, dashboard, routes, components, lib, db, tests
    if p.startswith(("src/","db/")):
        return "rout-os","R-OS","identity/os runtime (id/app pillars)"
    return "delete-review","R-DEL-UNKNOWN","no rule matched: explicit review, never silent os"


# Track D overrides: batch-1 mis-buckets are admin-only handlers (repo
# admin-import-boundary.test.ts already treats them as such); src/shared is
# the extracted design-system/i18n/shared-lib/db-client package layer.
BATCH1_ADMIN = {
 "src/lib/contact-triage.ts","src/lib/contact-triage-admin.server.ts",
 "src/lib/org-attestation/attestation-admin.functions.ts",
 "src/lib/env-health.functions.ts","src/lib/verification-requests.functions.ts",
 "src/lib/wallet/card-admin.functions.ts","src/lib/badge-claims-admin.server.ts",
}
_orig_classify = classify
def classify(p):
    if p.startswith("src/shared/"): return "rout-shared","R-SHARED","extracted shared package layer (design-system/i18n/rules/db-client)"
    if p in BATCH1_ADMIN: return "rout-admin","R-ADMIN-B1","batch-1 classifier override: admin-only handler"
    if p == "src/lib/feature-blocks.server.ts": return "rout-shared","R-SHARED","feature-block read model port (batch 1)"
    return _orig_classify(p)

IMP = re.compile(r"""(?:from|import|require\()\s*\(?\s*['"]([^'"]+)['"]""")
EXTS = ["", ".ts", ".tsx", ".js", ".jsx", ".mdx", ".json", ".css", "/index.ts", "/index.tsx", "/index.js"]
def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--max", type=int, default=None)
    ap.add_argument("--json", default=None); a = ap.parse_args()
    root = Path.cwd()
    files = subprocess.check_output(["git","ls-files"], text=True).splitlines()
    # include untracked new files in working tree (Draft branch pre-commit)
    untracked = subprocess.check_output(["git","ls-files","--others","--exclude-standard"], text=True).splitlines()
    files = sorted(set(files) | {f for f in untracked if not f.startswith(("exports/","node_modules/"))})
    target = {p: classify(p)[0] for p in files}
    fileset = set(files)
    def resolve(src, spec):
        if spec.startswith("@/"): base = "src/" + spec[2:]
        elif spec.startswith("."):
            parts = []
            for seg in (str(Path(src).parent / spec)).split("/"):
                if seg == "..":
                    if parts: parts.pop()
                elif seg not in (".", ""): parts.append(seg)
            base = "/".join(parts)
        else: return None
        base = base.split("?")[0]
        for e in EXTS:
            if base + e in fileset: return base + e
        return None
    edges = Counter(); detail = defaultdict(list)
    for p in files:
        if not p.endswith((".ts",".tsx",".js",".jsx")): continue
        fp = root / p
        if not fp.exists(): continue
        for lineno, line in enumerate(fp.read_text(errors="ignore").splitlines(), 1):
            if re.match(r"\s*(?:import|export)\s+type\b", line): continue
            for spec in IMP.findall(line):
                r = resolve(p, spec)
                if r is None: continue
                x, y = target[p], target[r]
                if x != y:
                    edges[f"{x} -> {y}"] += 1
                    detail[f"{x} -> {y}"].append(f"{p}:{lineno} -> {r}")
    key = edges["rout-admin -> rout-os"] + edges["rout-admin -> rout-web-public"]
    out = {"admin_os_web": key,
           "admin_os": edges["rout-admin -> rout-os"],
           "admin_web": edges["rout-admin -> rout-web-public"],
           "os_admin": edges["rout-os -> rout-admin"],
           "admin_shared": edges["rout-admin -> rout-shared"],
           "shared_os_web": edges["rout-shared -> rout-os"] + edges["rout-shared -> rout-web-public"],
           "edges": dict(sorted(edges.items(), key=lambda kv: -kv[1])),
           "admin_os_targets": Counter(d.split(" -> ")[1] for d in detail["rout-admin -> rout-os"]).most_common(),
           "admin_web_detail": detail["rout-admin -> rout-web-public"],
           "shared_os_detail": detail["rout-shared -> rout-os"][:50]}
    print(json.dumps(out, indent=1))
    if a.json: Path(a.json).write_text(json.dumps(out, indent=1))
    if a.max is not None and key > a.max:
        print(f"RATCHET FAIL admin->os+web {key} > {a.max}", file=sys.stderr); return 1
    return 0
if __name__ == "__main__": sys.exit(main())
