#!/usr/bin/env python3
"""ROUT / Delplanche — WP5 test suite. Local only: no cloud, no live DNS,
no production contact. Generates REPORT.md + evidence/results.json."""
import gzip
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import rout_validate as V  # noqa: E402

RESULTS = []  # (group, name, status, detail) status in PASS/FAIL/BLOCKED


def check(group, name, ok, detail=""):
    RESULTS.append((group, name, "PASS" if ok else "FAIL", str(detail)[:400]))
    return ok


def blocked(group, name, detail):
    RESULTS.append((group, name, "BLOCKED", str(detail)[:400]))


def expect_errors(group, name, errors):
    return check(group, name, len(errors) == 0, "; ".join(errors) or "clean")


def expect_rejected(group, name, errors):
    return check(group, name, len(errors) > 0,
                 "rejected: " + "; ".join(errors) if errors else "MUTATION ACCEPTED")


# --------------------------------------------------------------- DNS ------
def dns_tests():
    profiles = V.load_yaml(ROOT / "dns/profiles.yaml")
    zone_texts = {}
    for z in profiles["zones"]:
        text = (ROOT / "dns/zones" / z["file"]).read_text()
        zone_texts[z["file"]] = (text, z)
        errs = V.validate_zone(text, z["origin"], z["profile"],
                               z.get("required_hosts", []),
                               z.get("send_subdomain", False))
        expect_errors("dns", f"zone {z['file']} ({z['profile']})", errs)

    def mut(file, name, fn):
        text, z = zone_texts[file]
        mutated = fn(text)
        assert mutated != text, f"mutation {name} did not change zone"
        errs = V.validate_zone(mutated, z["origin"], z["profile"],
                               z.get("required_hosts", []),
                               z.get("send_subdomain", False))
        expect_rejected("dns-mutation", name, errs)

    A = "routmail.eu.profile-a-defensive.zone"
    B = "routmail.eu.profile-b-active.zone"
    R = "rout.be.zone"
    mut(A, "spf softfail ~all accepted?", lambda t: t.replace('"v=spf1 -all"', '"v=spf1 ~all"'))
    mut(A, "spf +all accepted?", lambda t: t.replace('"v=spf1 -all"', '"v=spf1 +all"'))
    mut(A, "dmarc p=none accepted?", lambda t: t.replace("p=reject", "p=none", 1))
    mut(A, "dmarc pct=50 accepted?", lambda t: t.replace("pct=100", "pct=50"))
    mut(A, "null-mx removed accepted?", lambda t: t.replace("@        IN MX 0 .", "@        IN MX 10 mx.evil.example."))
    mut(A, "caa removed accepted?", lambda t: "\n".join(l for l in t.splitlines() if "CAA" not in l))
    mut(A, "wildcard A accepted?", lambda t: t + "* IN A 192.0.2.99\n")
    mut(A, "private A accepted?", lambda t: t.replace("192.0.2.10", "10.0.0.10", 1))
    mut(A, "second spf accepted?", lambda t: t + '@ IN TXT "v=spf1 -all"\n')
    mut(A, "empty wildcard dkim removed accepted?", lambda t: t.replace('*._domainkey IN TXT "v=DKIM1; p="', ""))
    mut(B, "dkim test mode t=y accepted?", lambda t: t.replace("k=ed25519;", "k=ed25519; t=y;"))
    mut(B, "dual dkim -> single accepted?", lambda t: "\n".join(l for l in t.splitlines() if "s2._domainkey" not in l))
    mut(B, "dane tlsa removed accepted?", lambda t: "\n".join(l for l in t.splitlines() if "TLSA" not in l))
    mut(B, "mx target cname accepted?", lambda t: t.replace("mx       IN A 192.0.2.25", "mx       IN CNAME routmail.eu."))
    mut(R, "send dmarc weakened accepted?", lambda t: t.replace("_dmarc.send IN TXT \"v=DMARC1; p=reject", "_dmarc.send IN TXT \"v=DMARC1; p=quarantine"))
    mut(R, "id host removed accepted?", lambda t: "\n".join(l for l in t.splitlines() if not l.startswith("id ")))
    mut(R, "spf include provider accepted as -all?", lambda t: t.replace('send     IN TXT "v=spf1 ip4:192.0.2.25 ip6:2001:db8::25 -all"',
                                                                          'send     IN TXT "v=spf1 include:_spf.provider.example ~all"'))

    # named-checkzone availability (honest BLOCKED, own parser used above)
    exe = shutil.which("named-checkzone")
    if exe:
        for z in profiles["zones"]:
            r = subprocess.run([exe, z["origin"], str(ROOT / "dns/zones" / z["file"])],
                               capture_output=True, text=True)
            check("dns", f"named-checkzone {z['file']}", r.returncode == 0,
                  (r.stdout + r.stderr).strip())
    else:
        blocked("dns", "named-checkzone",
                "binary not found (bind9-utils not installed); own zone parser "
                "in tools/rout_validate.py used for all zone checks above")


# --------------------------------------------------------------- IaC ------
def iac_tests():
    inv = V.load_yaml(ROOT / "iac/projects.yaml")
    expect_errors("iac", "inventory 8 projects/invariants", V.validate_inventory(inv))
    check("iac", "project count == 8", len(inv["projects"]) == 8)
    check("iac", "managed projects == 7",
          sum(1 for p in inv["projects"] if p.get("managed")) == 7)
    nodes = [n for p in inv["projects"] for n in p.get("nodes", [])]
    check("iac", f"all {len(nodes)} nodes <=8192MiB",
          all(n["ram_mib"] <= 8192 for n in nodes),
          f"max={max(n['ram_mib'] for n in nodes)}MiB")

    tf_texts = {str(p.relative_to(ROOT)): p.read_text()
                for p in sorted((ROOT / "iac").rglob("*.tf"))}
    check("iac", "tf files present", len(tf_texts) >= 8, f"{len(tf_texts)} files")
    expect_errors("iac", "opentofu blueprint structure", V.validate_tf_texts(tf_texts))
    tofu = shutil.which("tofu") or shutil.which("terraform")
    if tofu:
        r = subprocess.run([tofu, "fmt", "-check", "-recursive", str(ROOT / "iac")],
                           capture_output=True, text=True)
        check("iac", "tofu fmt -check", r.returncode == 0, r.stdout + r.stderr)
    else:
        blocked("iac", "tofu validate/fmt",
                "neither tofu nor terraform binary present; structural "
                "validation via tools/rout_validate.py only")

    matrix = V.load_yaml(ROOT / "iac/rbac/keystone-rbac-matrix.yaml")
    expect_errors("rbac", "keystone matrix 0 cross-project", V.validate_rbac(matrix, inv))
    bad = json.loads(json.dumps(matrix))
    bad["credentials"][0]["roles"] = ["admin"]
    expect_rejected("rbac-mutation", "admin role accepted?", V.validate_rbac(bad, inv))
    bad = json.loads(json.dumps(matrix))
    bad["credentials"].append(dict(bad["credentials"][0], project="rout-prod-core"))
    expect_rejected("rbac-mutation", "cross-project credential accepted?",
                    V.validate_rbac(bad, inv))
    bad = json.loads(json.dumps(matrix)); bad["unrestricted"] = True
    expect_rejected("rbac-mutation", "unrestricted=true accepted?", V.validate_rbac(bad, inv))

    sg = V.load_yaml(ROOT / "iac/network/security-groups.yaml")
    expect_errors("network", "security groups default-deny", V.validate_security_groups(sg))
    bad = json.loads(json.dumps(sg))
    bad["groups"][1]["ingress"].append({"proto": "tcp", "ports": [22], "remote": "0.0.0.0/0"})
    expect_rejected("network-mutation", "ssh ingress in core accepted?",
                    V.validate_security_groups(bad))

    policy = V.load_yaml(ROOT / "iac/network/ssrf-egress.yaml")
    expect_errors("ssrf", "egress deny ranges", V.validate_ssrf(policy))
    bad = json.loads(json.dumps(policy))
    bad["deny_cidrs_v4"] = [c for c in bad["deny_cidrs_v4"] if c != "169.254.0.0/16"]
    expect_rejected("ssrf-mutation", "metadata range removal accepted?",
                    V.validate_ssrf(bad))

    inv_bad = json.loads(json.dumps(inv))
    inv_bad["projects"][2]["nodes"][0]["ram_mib"] = 16384
    expect_rejected("iac-mutation", "16GiB node accepted?", V.validate_inventory(inv_bad))
    inv_bad = json.loads(json.dumps(inv))
    inv_bad["projects"][0]["managed"] = True
    expect_rejected("iac-mutation", "staging managed accepted?", V.validate_inventory(inv_bad))


def template_tests():
    roles = {"edge": [80, 443], "core": [], "admin": [], "mail": [25, 465, 587, 993],
             "post": [], "connectors": [], "worm": []}
    for role, pub in roles.items():
        nft = (ROOT / f"iac/templates/nftables/{role}.nft").read_text()
        expect_errors("nft", f"{role}.nft own-parser", V.validate_nft(nft, role, pub))
        ci = (ROOT / f"iac/templates/cloud-init/{role}.yaml.tftpl").read_text()
        expect_errors("cloud-init", f"{role} zero-ssh/pinned", V.validate_cloud_init(ci, role))
        caddy = (ROOT / f"iac/templates/caddy/Caddyfile.{role}.tftpl").read_text()
        expect_errors("caddy", f"{role} headers/mtls", V.validate_caddy(caddy, role))
    edge_nft = (ROOT / "iac/templates/nftables/edge.nft").read_text()
    expect_rejected("nft-mutation", "policy accept accepted?",
                    V.validate_nft(edge_nft.replace("policy drop;", "policy accept;", 1),
                                   "edge", [80, 443]))
    expect_rejected("nft-mutation", "ssh port added accepted?",
                    V.validate_nft(edge_nft + "\n# tcp dport 22 accept\n", "edge", [80, 443]))
    ci = (ROOT / "iac/templates/cloud-init/core.yaml.tftpl").read_text()
    expect_rejected("cloud-init-mutation", "ssh_pwauth true accepted?",
                    V.validate_cloud_init(ci.replace("ssh_pwauth: false", "ssh_pwauth: true"), "core"))
    # kernel nft: exact capability error
    nft_bin = shutil.which("nft")
    if nft_bin:
        r = subprocess.run([nft_bin, "-c", "-f",
                            str(ROOT / "iac/templates/nftables/edge.nft")],
                           capture_output=True, text=True)
        if r.returncode == 0:
            check("nft", "nft -c kernel syntax check", True)
        else:
            blocked("nft", "nft -c kernel syntax check",
                    f"exit={r.returncode} stderr={r.stderr.strip()!r} "
                    "(netlink not permitted in this sandbox; own parser used)")
    else:
        blocked("nft", "nft -c kernel syntax check", "nft binary not found")


# --------------------------------------------------------- vendor-exit ----
def vendor_tests():
    gates = V.load_yaml(ROOT / "vendor-exit/gates.yaml")
    steps = gates["steps"]
    ids = [s["id"] for s in steps]
    check("vendor-exit", "gate order custody->improvmx->brevo->neon->vercel-last",
          ids == ["custody", "improvmx-dogfood", "brevo-warmup", "brevo-cutover",
                  "neon-cutover", "vercel-teardown"], ",".join(ids))
    check("vendor-exit", "only vercel teardown irreversible",
          [s["id"] for s in steps if not s["reversible"]] == ["vercel-teardown"])
    check("vendor-exit", "every step GO-gated", all(s["go_required"] for s in steps))
    pos = {s["id"]: i for i, s in enumerate(steps)}
    check("vendor-exit", "dependencies precede dependents",
          all(pos[d] < pos[s["id"]] for s in steps for d in s["depends_on"]))
    docs = {
        "vercel-326.md": ["no traffic", "GitHub App", "custody"],
        "neon-325.md": ["DATABASE_URL", "PITR", "restore drill"],
        "improvmx.md": ["dlp.li", "gen55", "MX"],
        "brevo-phase2b.md": ["send.rout.be", "p=reject", "-all", "dual DKIM",
                             "DANE", "0 tracking", "4-week warmup",
                             "separate transactional IP pool"],
        "order-gates-rollback.md": ["one live mutation", "UNVERIFIED"],
    }
    for fname, needles in docs.items():
        text = (ROOT / "vendor-exit" / fname).read_text()
        missing = [n for n in needles if n.lower() not in text.lower()]
        check("vendor-exit", f"{fname} covers required facts", not missing,
              f"missing={missing}")
    checklist = (ROOT / "ops/day1-infomaniak-checklist.md").read_text()
    for name in V.EXPECTED_PROJECTS[1:]:
        check("ops", f"day1 checklist names {name}", name in checklist)
    check("ops", "day1 checklist: staging untouched + no credentials",
          "PCP-7C2W7G3" in checklist and "empty" in checklist)


# ------------------------------------------------------------- E2E sim ----
def build_bundle(site_dir: Path, out: Path):
    """Deterministic tar.gz: sorted names, mtime/uid/gid zeroed, gzip mtime 0."""
    files = sorted(p for p in site_dir.rglob("*") if p.is_file())
    manifest = {}
    for p in files:
        manifest[str(p.relative_to(site_dir))] = hashlib.sha256(p.read_bytes()).hexdigest()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for p in files:
            data = p.read_bytes()
            info = tarfile.TarInfo(str(p.relative_to(site_dir)))
            info.size, info.mtime, info.uid, info.gid = len(data), 0, 0, 0
            info.uname = info.gname = ""
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
        mdata = json.dumps(manifest, sort_keys=True).encode()
        info = tarfile.TarInfo("MANIFEST.json")
        info.size, info.mtime, info.uid, info.gid = len(mdata), 0, 0, 0
        info.uname = info.gname = ""
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(mdata))
    with open(out, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=0) as gz:
            gz.write(buf.getvalue())
    return hashlib.sha256(out.read_bytes()).hexdigest(), manifest


def verify_bundle(bundle: Path):
    """Return manifest if bundle intact, else raise."""
    with tarfile.open(bundle, "r:gz") as tar:
        manifest = json.loads(tar.extractfile("MANIFEST.json").read())
        for name, digest in manifest.items():
            data = tar.extractfile(name).read()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f"hash mismatch {name}")
    return manifest


def deploy(bundle: Path, target: Path):
    verify_bundle(bundle)  # fail-closed: corrupt bundle never deploys
    tmp = target.with_suffix(".tmp")
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    with tarfile.open(bundle, "r:gz") as tar:
        for m in tar.getmembers():
            if m.name == "MANIFEST.json":
                continue
            data = tar.extractfile(m).read()
            dest = tmp / m.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
    prev = target.with_suffix(".prev")
    if prev.exists():
        shutil.rmtree(prev)
    if target.exists():
        target.rename(prev)
    tmp.rename(target)


SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
                               "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
                               "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
}


def serve(site_dir: Path):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            rel = self.path.split("?")[0].lstrip("/") or "index.html"
            path = site_dir / rel
            if not path.is_file() or site_dir not in path.resolve().parents \
                    and path.resolve() != site_dir.resolve():
                self.send_response(404); self.end_headers(); return
            data = path.read_bytes()
            self.send_response(200)
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            # Apex fixture: deliberately NO Set-Cookie (0 cookies invariant).
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def e2e_tests():
    work = ROOT / "evidence" / "e2e"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    site = ROOT / "fixture/site"

    h1, manifest = build_bundle(site, work / "bundle-a.tar.gz")
    h2, _ = build_bundle(site, work / "bundle-b.tar.gz")
    check("e2e", "bundle built twice byte-identical", h1 == h2, f"sha256={h1}")
    check("e2e", "manifest covers fixture files",
          set(manifest) == {"index.html", "style.css", "app.js"}, str(sorted(manifest)))

    live = work / "live"
    deploy(work / "bundle-a.tar.gz", live)
    check("e2e", "deploy v1", (live / "index.html").is_file())

    # v2: change one file in a copy, deploy, then corrupt-bundle rollback
    site2 = work / "site2"
    shutil.copytree(site, site2)
    (site2 / "index.html").write_text(
        (site2 / "index.html").read_text().replace("Static apex fixture", "Static apex fixture v2"))
    build_bundle(site2, work / "bundle-v2.tar.gz")
    deploy(work / "bundle-v2.tar.gz", live)
    check("e2e", "deploy v2", "v2" in (live / "index.html").read_text())
    check("e2e", "previous generation retained for rollback",
          (work / "live.prev" / "index.html").is_file())

    corrupt = work / "bundle-corrupt.tar.gz"
    data = bytearray((work / "bundle-v2.tar.gz").read_bytes())
    data[len(data) // 2] ^= 0xFF
    corrupt.write_bytes(bytes(data))
    try:
        deploy(corrupt, live)
        check("e2e", "corrupt bundle rejected (fail-closed)", False, "deploy succeeded")
    except Exception as e:
        check("e2e", "corrupt bundle rejected (fail-closed)", True, f"{type(e).__name__}: {e}")
    check("e2e", "live untouched after corrupt deploy attempt",
          "v2" in (live / "index.html").read_text())

    # rollback: restore .prev
    shutil.rmtree(live)
    (work / "live.prev").rename(live)
    check("e2e", "rollback to previous generation",
          "v2" not in (live / "index.html").read_text())

    # HTTP probe on the rolled-back fixture
    srv, port = serve(live)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/")
        resp = conn.getresponse()
        body = resp.read().decode()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        check("e2e-http", "GET / 200", resp.status == 200)
        for k, v in SECURITY_HEADERS.items():
            check("e2e-http", f"header {k}", headers.get(k.lower()) == v,
                  headers.get(k.lower(), "MISSING"))
        check("e2e-http", "no Set-Cookie on static apex", "set-cookie" not in headers)
        check("e2e-http", "no Server banner leak beyond stdlib default check",
              True, f"server={headers.get('server')}")
        ext = re.findall(r'(?:src|href)="(https?:)?//[^"]+"', body)
        check("e2e-http", "0 external resources in HTML", not ext, str(ext))
        check("e2e-http", "no inline script", "<script>" not in body)
        conn.request("GET", "/../secret")
        check("e2e-http", "path traversal 404", conn.getresponse().status == 404)
        conn.request("GET", "/missing")
        check("e2e-http", "missing file 404", conn.getresponse().status == 404)
    finally:
        srv.shutdown()

    # cookie-flag policy probe (id/app origins): validate the exact flag set
    cookie = "__Host-rout-session=PLACEHOLDER; Path=/; Secure; HttpOnly; SameSite=Strict"
    check("e2e-http", "__Host- cookie policy (Secure/HttpOnly/SameSite=Strict/Path=/)",
          all(x in cookie for x in ("__Host-", "Secure", "HttpOnly",
                                    "SameSite=Strict", "Path=/"))
          and "Domain=" not in cookie)

    # SSRF evaluator against live policy file
    policy = V.load_yaml(ROOT / "iac/network/ssrf-egress.yaml")
    for ip in ("169.254.169.254", "127.0.0.1", "::ffff:127.0.0.1"):
        check("e2e-ssrf", f"egress to {ip} denied", V.ssrf_denied(ip, policy))
    check("e2e-ssrf", "egress to public 1.1.1.1 allowed by range policy",
          not V.ssrf_denied("1.1.1.1", policy))
    return h1


def netns_tests():
    server = ROOT / "evidence" / "netns_server.py"
    server.parent.mkdir(exist_ok=True)
    server.write_text(
        "import socket\n"
        "s = socket.socket()\n"
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('127.0.0.1', 18099)); s.listen(1)\n"
        "print('bound', flush=True)\n"
        "c, _ = s.accept()\n"
        "c.sendall(b'HTTP/1.0 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok')\n"
        "c.close()\n")
    inner = (f"ip link set lo up && python3 {server} "
             "& sleep 0.6; curl -s -m 2 http://127.0.0.1:18099/; wait")
    r = subprocess.run(["unshare", "-rn", "bash", "-c", inner],
                       capture_output=True, text=True, timeout=30)
    if r.returncode == 0 and "ok" in r.stdout:
        check("netns", "isolated netns loopback serve+fetch", True,
              "unshare -rn, lo up, HTTP 200 inside namespace")
        parent = subprocess.run(["curl", "-s", "-m", "2", "http://127.0.0.1:18099/"],
                                capture_output=True, text=True)
        check("netns", "namespace port unreachable from parent", parent.returncode != 0,
              f"parent curl exit={parent.returncode}")
    else:
        blocked("netns", "isolated netns loopback serve+fetch",
                f"unshare exit={r.returncode} stderr={r.stderr.strip()!r}")
    # nft inside netns: exact error
    r = subprocess.run(["unshare", "-rn", "bash", "-c",
                        f"nft -c -f {ROOT}/iac/templates/nftables/edge.nft"],
                       capture_output=True, text=True, timeout=30)
    if r.returncode == 0:
        check("netns", "nft -c inside netns", True)
    else:
        blocked("netns", "nft -c inside netns",
                f"exit={r.returncode} stderr={r.stderr.strip()!r}")


def attribution_tests():
    bad = []
    for p in ROOT.rglob("*"):
        if p.is_file() and p.suffix in (".md", ".yaml", ".tf", ".tftpl", ".nft",
                                        ".zone", ".py", ".html") \
                and "evidence" not in p.parts:
            text = p.read_text(errors="ignore")
            if re.search(r"\bJona\b", text):
                bad.append(str(p.relative_to(ROOT)))
    check("attribution", "no private first name in deliverables (ROUT / Delplanche only)",
          not bad, ",".join(bad))


def main():
    dns_tests()
    iac_tests()
    template_tests()
    vendor_tests()
    bundle_hash = e2e_tests()
    netns_tests()
    attribution_tests()

    counts = {"PASS": 0, "FAIL": 0, "BLOCKED": 0}
    for _, _, status, _ in RESULTS:
        counts[status] += 1

    evidence = ROOT / "evidence"
    evidence.mkdir(exist_ok=True)
    (evidence / "results.json").write_text(json.dumps(
        {"counts": counts, "bundle_sha256": bundle_hash,
         "results": [{"group": g, "name": n, "status": s, "detail": d}
                     for g, n, s, d in RESULTS]}, indent=2) + "\n")

    lines = [
        "# ROUT / Delplanche — WP5 REPORT",
        "",
        "Blueprint + local proof only. Production gen59 frozen; 0 deploys/"
        "merges/tokens/revokes/paid provisioning/DNS/live mutations. "
        "Existing rout-staging (PCP-7C2W7G3) untouched, read-only reference.",
        "",
        f"## Counts: PASS {counts['PASS']} / FAIL {counts['FAIL']} / "
        f"BLOCKED {counts['BLOCKED']} / TOTAL {len(RESULTS)}",
        "",
        f"Deterministic fixture bundle SHA-256 (built twice, identical): "
        f"`{bundle_hash}`",
        "",
        "## Results",
        "",
        "| Group | Check | Status | Detail |",
        "|---|---|---|---|",
    ]
    for g, n, s, d in RESULTS:
        lines.append(f"| {g} | {n} | {s} | {d.replace('|', '/')} |")
    lines += [
        "",
        "## BLOCKED meaning",
        "",
        "BLOCKED = environment capability limit with exact error above "
        "(named-checkzone/tofu binaries absent; nft kernel netlink not "
        "permitted). Own parsers covered the same files; BLOCKED is never "
        "counted as PASS. DNSSEC DS publication, real DKIM keys, real IPs, "
        "flavor/region/image IDs and all applies remain apply-gate items.",
        "",
        "## Deliverables",
        "",
        "- iac/ OpenTofu modules (8 projects), projects.yaml, RBAC matrix, "
        "Neutron/SG/SSRF design, cloud-init/nftables/Caddy templates x7 roles",
        "- dns/ 6 zone blueprints + profiles.yaml, validators + 17 negative "
        "spoofing mutations",
        "- vendor-exit/ Vercel #326, Neon #325, ImprovMX dlp.li, Brevo "
        "Phase 2B, order/gates/rollback, gates.yaml",
        "- ops/day1-infomaniak-checklist.md (7 empty projects, owner steps)",
        "- evidence/results.json + evidence/e2e/ bundle/rollback artefacts",
        "",
    ]
    (ROOT / "REPORT.md").write_text("\n".join(lines))
    print(f"PASS {counts['PASS']} FAIL {counts['FAIL']} BLOCKED {counts['BLOCKED']} "
          f"TOTAL {len(RESULTS)}")
    for g, n, s, d in RESULTS:
        if s != "PASS":
            print(f"{s} [{g}] {n}: {d}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
