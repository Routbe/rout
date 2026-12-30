#!/usr/bin/env python3
"""WP3 split playbook classifier — ROUT / Delplanche.
Deterministic first-match rules over `git ls-files` of a READ-ONLY clone.
No production code is touched; output is inventory CSV/JSON only.
Targets (ADR-000 subset named in WP3 task):
 rout-os rout-admin rout-connectors rout-tcb rout-spec rout-web-public
 rout-mail rout-post rout-ops delete-review
Note: ADR-000 also has rout-core/-desktop/-ios/-android; WP3 buckets fold
pure crypto/core candidates into rout-tcb (marked core_candidate=true)
so counts stay in the 10 named buckets. That fold is a limit, not a decision.
"""
import csv, json, re, subprocess, sys
from collections import Counter, defaultdict
from pathlib import Path

CLONE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.home()/"workspace/track6-web-public-20261229/repo"
OUT = Path(__file__).resolve().parent

# Explicit overrides: exact path -> (target, reason). Checked before rules.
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

def main():
    head = subprocess.check_output(["git","-C",str(CLONE),"rev-parse","HEAD"],text=True).strip()
    log = subprocess.check_output(["git","-C",str(CLONE),"log","-1","--format=%ci %s"],text=True).strip()
    files = subprocess.check_output(["git","-C",str(CLONE),"ls-files"],text=True).splitlines()
    rows=[]
    for p in files:
        t,rule,why = classify(p)
        rows.append({"path":p,"target":t,"rule":rule,"reason":why,
                     "core_candidate": t=="rout-tcb"})
    counts = Counter(r["target"] for r in rows)
    rules = Counter(r["rule"] for r in rows)
    unknown = [r for r in rows if r["rule"]=="R-DEL-UNKNOWN"]
    assert sum(counts.values())==len(files), "count mismatch"
    with open(OUT/"inventory.csv","w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["path","target","rule","reason","core_candidate"]); w.writeheader(); w.writerows(rows)
    summary={"source_clone":str(CLONE),"source_commit":head,"source_log":log,
             "total_tracked":len(files),"counts":dict(sorted(counts.items())),
             "rule_counts":dict(sorted(rules.items())),"unknown":len(unknown),
             "unknown_paths":[r["path"] for r in unknown],
             "overrides":len(OVERRIDES)}
    (OUT/"inventory.json").write_text(json.dumps({"summary":summary,"files":rows},indent=1))
    (OUT/"summary.json").write_text(json.dumps(summary,indent=1))
    print(json.dumps(summary,indent=1))

if __name__=="__main__":
    main()
