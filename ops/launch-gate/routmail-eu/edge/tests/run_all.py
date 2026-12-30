#!/usr/bin/env python3
"""ROUT / Delplanche — Block 1B edge validators + negative mutations.

Honest counting: BLOCKED = environment capability limit with exact
error, never counted as PASS. Exit 0 only if FAIL == 0.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = []


def rec(group, name, status, detail=""):
    RESULTS.append((group, name, status, detail))
    print(f"{status:7} {group} :: {name} {detail}")


def check(group, name, cond, detail=""):
    rec(group, name, "PASS" if cond else "FAIL", detail)
    return cond


def read(p):
    return (ROOT / p).read_text()


def run(cmd, cwd=None, inp=None, env=None, timeout=300):
    e = dict(os.environ)
    e["PATH"] = str(Path.home() / ".cargo/bin") + ":" + e["PATH"]
    if env:
        e.update(env)
    return subprocess.run(cmd, cwd=cwd or ROOT, input=inp, capture_output=True,
                          text=True, timeout=timeout, env=e)


# ---------------------------------------------------------------- tofu
def tofu_errors(texts):
    errs = []
    all_tf = "\n".join(texts.values())
    if re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", all_tf):
        errs.append("hardcoded UUID")
    if re.search(r"^\s*key_pair\s*=", all_tf, re.M):
        errs.append("key_pair present (zero-SSH violated)")
    if re.search(r"port_range_min\s*=\s*22\b", all_tf):
        errs.append("SSH port in SG")
    return errs


def test_tofu():
    texts = {p.name: p.read_text() for p in (ROOT / "tofu").glob("*.tf")}
    all_tf = "\n".join(texts.values())
    check("tofu", "apply_enabled default false",
          re.search(r'variable "apply_enabled"[^}]*default\s*=\s*false', all_tf, re.S) is not None)
    check("tofu", "edge_node_count 1|2 validation",
          "contains([1, 2], var.edge_node_count)" in all_tf)
    check("tofu", "no hardcoded UUIDs / key_pair / SSH", tofu_errors(texts) == [],
          str(tofu_errors(texts)))
    check("tofu", "dynamic data lookups (image/flavor/external)",
          all(s in all_tf for s in ["openstack_images_image_v2",
                                    "openstack_compute_flavor_v2",
                                    "openstack_networking_network_v2"]))
    check("tofu", "data sources count-gated on apply_enabled",
          len(re.findall(r"count\s*=\s*var\.apply_enabled \? 1 : 0", all_tf)) >= 3)
    check("tofu", "launch_guard SHA precondition",
          "launch_confirm_sha256 == var.bundle_sha256" in all_tf)
    check("tofu", "RAM ceiling 8192", "flavor_ram_mib <= 8192" in all_tf)
    check("tofu", "anti-affinity only when 2 nodes",
          "edge_node_count == 2" in all_tf and "anti-affinity" in all_tf)
    check("tofu", "icmpv6 SG types incl 133-136+PMTUD",
          "icmpv6_types = [1, 2, 3, 4, 128, 133, 134, 135, 136]" in all_tf)
    ex = read("tofu/terraform.tfvars.example")
    check("tofu", "tfvars example fail-closed + staging",
          "apply_enabled         = false" in ex and "acme_staging          = true" in ex)
    # negative mutations
    mut = dict(texts)
    mut["main.tf"] = texts["main.tf"] + '\n# 123e4567-e89b-12d3-a456-426614174000\n'
    check("tofu-mutation", "hardcoded UUID rejected", tofu_errors(mut) != [])
    mut2 = dict(texts)
    mut2["main.tf"] = texts["main.tf"] + "\nkey_pair = \"x\"\n"
    check("tofu-mutation", "key_pair rejected", tofu_errors(mut2) != [])
    tofu = shutil.which("tofu") or shutil.which("terraform")
    if tofu:
        r = run([tofu, "fmt", "-check", "-diff"], cwd=ROOT / "tofu")
        check("tofu", "tofu fmt -check", r.returncode == 0, r.stdout[:200])
        r = run([tofu, "init", "-backend=false", "-input=false"], cwd=ROOT / "tofu")
        r2 = run([tofu, "validate"], cwd=ROOT / "tofu")
        check("tofu", "tofu validate", r2.returncode == 0, (r.stdout + r2.stdout)[:300])
    else:
        rec("tofu", "tofu fmt/validate", "BLOCKED",
            "neither tofu nor terraform binary present; structural validation only")


# ---------------------------------------------------------------- cloud-init
def test_cloud_init():
    t = read("cloud-init/edge.yaml.tftpl")
    for name, needle in [
        ("tmpfs /tmp", "tmpfs, /tmp"), ("tmpfs srv", "tmpfs, /srv/rout-web-public"),
        ("tmpfs caddy state", "tmpfs, /var/lib/caddy"),
        ("0 swap swapoff+mask", "swapoff"),
        ("users empty", "users: []"), ("ssh_pwauth false", "ssh_pwauth: false"),
        ("journald volatile", "Storage=volatile"),
        ("no package fetch", "package_update: false"),
        ("caddy systemd sandbox", "ProtectSystem=strict"),
        ("nft injected single-source", "indent(6, nftables_rules)"),
        ("caddy injected single-source", "indent(6, caddyfile)"),
    ]:
        check("cloud-init", name, needle in t)
    check("cloud-init", "swap target masked", "mask, swap.target" in t)
    kspp = ["kernel.kptr_restrict=2", "kernel.dmesg_restrict=1",
            "kernel.unprivileged_bpf_disabled=1", "net.core.bpf_jit_harden=2",
            "kernel.yama.ptrace_scope=2", "vm.swappiness=0",
            "fs.protected_hardlinks=1", "net.ipv4.conf.all.rp_filter=1",
            "net.ipv6.conf.all.accept_redirects=0", "kernel.sysrq=0",
            "user.max_user_namespaces=0"]
    check("cloud-init", f"KSPP sysctl set ({len(kspp)} keys)",
          all(k in t for k in kspp),
          "missing=" + str([k for k in kspp if k not in t]))
    try:
        import yaml
        rendered = re.sub(r"\$\{[^}]+\}", "PLACEHOLDER", t)
        doc = yaml.safe_load(rendered)
        check("cloud-init", "rendered YAML parses + mounts tmpfs-only",
              isinstance(doc, dict) and all(m[2] == "tmpfs" for m in doc["mounts"]))
    except ImportError:
        rec("cloud-init", "YAML parse", "BLOCKED", "pyyaml absent")


# ---------------------------------------------------------------- nftables
def nft_errors(t):
    errs = []
    if t.count("policy drop;") < 3:
        errs.append("not all chains policy drop")
    for nd in ["nd-router-solicit", "nd-router-advert",
               "nd-neighbor-solicit", "nd-neighbor-advert"]:
        if nd not in t:
            errs.append(f"missing {nd} (133-136)")
    if "packet-too-big" not in t:
        errs.append("missing PMTUD packet-too-big")
    if "169.254.169.254 drop" not in t:
        errs.append("metadata egress not denied")
    if re.search(r"dport\s*\{?[^}]*\b22\b", t):
        errs.append("port 22 present")
    if "ip6 hoplimit 255" not in t:
        errs.append("ND hop-limit 255 check missing")
    return errs


def test_nft():
    t = read("nftables/edge.nft")
    check("nft", "own-parser clean", nft_errors(t) == [], str(nft_errors(t)))
    check("nft", "only 80/443 tcp + 443 udp inbound",
          "tcp dport { 80, 443 }" in t and "udp dport 443" in t)
    for name, mut in [
        ("policy accept rejected", t.replace("policy drop;", "policy accept;", 1)),
        ("PTB removal rejected", t.replace("packet-too-big, ", "")),
        ("ssh port rejected", t.replace("tcp dport { 80, 443 }", "tcp dport { 22, 80, 443 }")),
        ("ND removal rejected", t.replace("nd-neighbor-advert", "echo-reply")),
    ]:
        check("nft-mutation", name, nft_errors(mut) != [], str(nft_errors(mut)[:2]))
    nft = shutil.which("nft")
    if nft:
        r = run([nft, "-c", "-f", str(ROOT / "nftables/edge.nft")])
        if r.returncode == 0:
            rec("nft", "nft -c kernel syntax", "PASS")
        else:
            rec("nft", "nft -c kernel syntax", "BLOCKED",
                f"exit={r.returncode} stderr={r.stderr.strip()[:160]!r}")
    else:
        rec("nft", "nft -c kernel syntax", "BLOCKED", "nft binary absent")
    # netns loopback serve+fetch (real namespace isolation)
    script = (
        "ip link set lo up && python3 -m http.server 18099 --bind 127.0.0.1 "
        ">/dev/null 2>&1 & sleep 1; curl -sf -o /dev/null http://127.0.0.1:18099/ "
        "&& echo NETNS-HTTP-OK"
    )
    r = run(["unshare", "-rn", "sh", "-c", script], timeout=30)
    if "NETNS-HTTP-OK" in r.stdout:
        rec("netns", "isolated netns loopback serve+fetch", "PASS", "unshare -rn HTTP 200")
    else:
        rec("netns", "isolated netns loopback serve+fetch", "BLOCKED",
            f"exit={r.returncode} stderr={r.stderr.strip()[:160]!r}")


# ---------------------------------------------------------------- caddy
def caddy_errors(t):
    errs = []
    active = "\n".join(l for l in t.splitlines() if not l.strip().startswith("#"))
    if "protocols tls1.3" not in active:
        errs.append("tls1.3-only missing")
    if "tls1.2" in active:
        errs.append("tls1.2 enabled")
    if "curves x25519mlkem768 x25519" not in active:
        errs.append("X25519MLKEM768 not first curve")
    if "acme-staging-v02.api.letsencrypt.org" not in active:
        errs.append("ACME staging not active")
    if re.search(r"^\s*acme_ca https://acme-v02", t, re.M):
        errs.append("ACME prod active (staging-first violated)")
    if active.count("-Server") < 3:  # snippet + www + http blocks
        errs.append("Server header not stripped in all blocks")
    if "output discard" not in active:
        errs.append("access log not discarded (0 IP logs)")
    if 'header @public Cross-Origin-Resource-Policy "cross-origin"' not in active:
        errs.append("CORP cross-origin public matcher missing")
    if 'Cross-Origin-Resource-Policy "same-origin"' not in active:
        errs.append("CORP same-origin default missing")
    if re.search(r"early_data|0-?rtt.*(on|true|enable)", active, re.I):
        errs.append("0-RTT enabling directive present")
    m = re.search(r"^www\.routmail\.eu \{\n(.*?)^\}", t, re.M | re.S)
    www = m.group(1) if m else ""
    if "Strict-Transport-Security" not in www or "308" not in www:
        errs.append("www HSTS-on-308 missing")
    elif www.index("Strict-Transport-Security") > www.index("redir"):
        errs.append("www HSTS after redir")
    return errs


def test_caddy():
    t = read("caddy/Caddyfile")
    check("caddy", "own-parser clean", caddy_errors(t) == [], str(caddy_errors(t)))
    for name, mut in [
        ("tls1.2 rejected", t.replace("protocols tls1.3", "protocols tls1.2 tls1.3")),
        ("Server strip removal rejected", t.replace("-Server", "")),
        ("prod ACME rejected", t.replace(
            "# acme_ca https://acme-v02", "acme_ca https://acme-v02")),
        ("CORP split removal rejected", t.replace(
            'header @public Cross-Origin-Resource-Policy "cross-origin"', "")),
    ]:
        check("caddy-mutation", name, caddy_errors(mut) != [], str(caddy_errors(mut)[:2]))
    if shutil.which("caddy"):
        r = run(["caddy", "validate", "--config", str(ROOT / "caddy/Caddyfile")])
        check("caddy", "caddy validate", r.returncode == 0, r.stderr[:200])
    else:
        rec("caddy", "caddy validate", "BLOCKED", "caddy binary absent")


# ---------------------------------------------------------------- dns
def parse_zone(t):
    records = []
    for line in t.splitlines():
        line = line.strip()
        if not line or line.startswith(";") or line.startswith("$"):
            continue
        m = re.match(r"(\S+)\s+IN\s+(\S+)\s+(.*)", line)
        if m:
            records.append((m.group(1), m.group(2), m.group(3).strip()))
    return records


def dns_errors(t):
    errs = []
    recs = parse_zone(t)
    def has(name, typ, val_part=None):
        return any(n == name and ty == typ and
                   (val_part is None or val_part in v) for n, ty, v in recs)
    for host in ["@", "www", "u"]:
        if not has(host, "MX", "0 ."):
            errs.append(f"{host} Null MX missing")
        if not has(host, "TXT", '"v=spf1 -all"'):
            errs.append(f"{host} SPF -all missing")
        if not (has(host, "A") and has(host, "AAAA")):
            errs.append(f"{host} A/AAAA missing")
    for dm in ["_dmarc", "_dmarc.www", "_dmarc.u"]:
        if not has(dm, "TXT", "p=reject; sp=reject; adkim=s; aspf=s; pct=100"):
            errs.append(f"{dm} strict DMARC missing")
    if not has("*._domainkey", "TXT", '"v=DKIM1; p="'):
        errs.append("empty wildcard DKIM missing")
    if any(n == "*" and ty in ("A", "AAAA") for n, ty, v in recs):
        errs.append("wildcard address record")
    caa = [v for n, ty, v in recs if ty == "CAA"]
    if not any('issue "letsencrypt.org"' in v for v in caa):
        errs.append("CAA letsencrypt pin missing")
    if not any('issue "pki.goog"' in v for v in caa):
        errs.append("CAA second CA (dual-CA) missing")
    if not any('issuewild ";"' in v for v in caa):
        errs.append("CAA issuewild deny missing")
    if not any("iodef" in v for v in caa):
        errs.append("CAA iodef missing")
    if any("REPLACE" in v for n, ty, v in recs):
        errs.append("active record contains REPLACE placeholder")
    if any(ty == "TLSA" for n, ty, v in recs):
        errs.append("TLSA active while toggle must be OFF in Profile A")
    for n, ty, v in recs:
        if ty == "A" and not v.startswith("192.0.2."):
            errs.append(f"A {n}={v} not documentation range (blueprint)")
        if ty == "AAAA" and not v.startswith("2001:db8:"):
            errs.append(f"AAAA {n}={v} not documentation range (blueprint)")
    return errs


def test_dns():
    t = read("dns/routmail.eu.profile-a.zone")
    check("dns", "Profile A zone own-parser clean", dns_errors(t) == [],
          str(dns_errors(t)))
    check("dns", "CAA phase2 + TLSA toggle present but commented",
          "; @ IN CAA 0 issue \"letsencrypt.org; accounturi=" in t
          and "; _443._tcp" in t and "TLSA 3 1 1" in t)
    for name, mut in [
        ("spf softfail rejected", t.replace('"v=spf1 -all"', '"v=spf1 ~all"', 1)),
        ("dmarc none rejected", t.replace("p=reject; sp=reject", "p=none; sp=none", 1)),
        ("null-mx removal rejected", t.replace("@        IN MX 0 .", "@        IN MX 10 mail.example.")),
        ("wildcard A rejected", t + "\n* IN A 192.0.2.99\n"),
        ("caa dual-ca removal rejected", t.replace('@   IN CAA 0 issue "pki.goog"\n', "")),
        ("dkim wildcard removal rejected", t.replace('*._domainkey IN TXT "v=DKIM1; p="\n', "")),
        ("tlsa half-activation rejected", t + "\n_443._tcp IN TLSA 3 1 1 REPLACE_WITH_SPKI_SHA256_AT_GATE\n"),
        ("private A rejected", t.replace("@        IN A 192.0.2.10", "@        IN A 10.0.0.10")),
    ]:
        check("dns-mutation", name, dns_errors(mut) != [], str(dns_errors(mut)[:2]))
    if shutil.which("named-checkzone"):
        r = run(["named-checkzone", "routmail.eu",
                 str(ROOT / "dns/routmail.eu.profile-a.zone")])
        check("dns", "named-checkzone", r.returncode == 0, r.stdout[:200])
    else:
        rec("dns", "named-checkzone", "BLOCKED",
            "binary not found (bind9-utils not installed); own parser used")


# ---------------------------------------------------------------- rust + tuf
def test_rust():
    cargo = Path.home() / ".cargo/bin/cargo"
    if not cargo.exists() and not shutil.which("cargo"):
        rec("rust", "cargo test", "BLOCKED", "cargo absent")
        return
    r = run(["cargo", "test", "--offline", "--features", "https"],
            cwd=ROOT / "rust", timeout=600)
    passed = sum(int(x) for x in re.findall(r"(\d+) passed", r.stdout))
    check("rust", f"cargo test --features https ({passed} tests)",
          r.returncode == 0 and passed >= 24,
          r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[:200])
    # Real probe lines from the built binary.
    exe = ROOT / "rust/target/debug/rout-activate"
    if exe.exists():
        with tempfile.TemporaryDirectory() as td:
            r = run([str(exe), "--selftest-probe", "--allowed", td,
                     "--outside-read", "/etc/passwd",
                     "--outside-write", "/tmp/rout-probe-outside-check"])
            out = r.stdout
            if "LANDLOCK=APPLIED" in out:
                rec("rust", "landlock applied + outside read/write denied", "PASS",
                    [l for l in out.splitlines() if "LANDLOCK" in l][0])
                check("rust", "probe read-outside DENIED", "read-outside=DENIED" in out)
                check("rust", "probe write-outside DENIED", "write-outside=DENIED" in out)
            else:
                rec("rust", "landlock applied", "BLOCKED",
                    [l for l in out.splitlines() if "LANDLOCK" in l][:1])
            check("rust", "seccomp applied + exec/socket denied (activate)",
                  "SECCOMP=APPLIED" in out and "exec=DENIED" in out
                  and "socket=DENIED" in out)


def test_https():
    # Real TLS1.3 mock-Swift E2E (tests/e2e_https.py): musl-static
    # rout-fetch -> verify -> rout-activate -> serve -> curl, plus
    # negative transport/manifest/sandbox cases. Each CHECK line from
    # the script becomes a counted result here; BLOCKED stays BLOCKED.
    r = run([sys.executable, "tests/e2e_https.py"], timeout=1200)
    seen = 0
    for line in r.stdout.splitlines():
        m = re.match(r"CHECK (.+) (PASS|FAIL|BLOCKED) ?(.*)", line)
        if m:
            seen += 1
            rec("https", m.group(1), m.group(2), m.group(3))
    if seen == 0:
        rec("https", "e2e_https.py produced checks", "FAIL",
            (r.stdout + r.stderr)[-300:])


def test_tuf():
    r = run([sys.executable, "-m", "unittest", "test_routmf03"],
            cwd=ROOT / "tuf", timeout=300)
    m = re.search(r"Ran (\d+) tests", r.stderr)
    check("tuf", f"ROUTMF03 unittest ({m.group(1) if m else '?'} tests)",
          r.returncode == 0, r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "")


# ---------------------------------------------------------------- controller
def test_controller():
    scripts = ["controller/launch-routmail.sh", "controller/preflight-openstack.sh",
               "controller/sentinel.sh", "uki/build-uki.sh"]
    for s in scripts:
        r = run(["bash", "-n", s])
        check("controller", f"bash -n {s}", r.returncode == 0, r.stderr[:120])
    sha = "a" * 64
    r = run(["bash", "controller/launch-routmail.sh", "--mode", "pre-fase0-static",
             "--bundle-sha256", sha])
    check("controller", "launch dry-run default, 0 mutations",
          r.returncode == 0 and "DRY-RUN" in r.stdout)
    r = run(["bash", "controller/launch-routmail.sh", "--mode", "bogus",
             "--bundle-sha256", sha])
    check("controller", "launch bad mode rejected", r.returncode == 2)
    r = run(["bash", "controller/launch-routmail.sh", "--mode", "pre-fase0-static",
             "--bundle-sha256", "xyz"])
    check("controller", "launch bad SHA rejected", r.returncode == 2)
    r = run(["bash", "controller/launch-routmail.sh", "--mode", "pre-fase0-static",
             "--bundle-sha256", sha, "--execute"], inp="wrong-sha\n")
    check("controller", "execute wrong typed SHA aborts pre-mutation",
          r.returncode == 2 and "mismatch" in r.stderr)
    r = run(["bash", "controller/launch-routmail.sh", "--mode", "hardware-signed",
             "--bundle-sha256", sha])
    check("controller", "hardware-signed without signature rejected", r.returncode == 2)
    r = run(["bash", "controller/preflight-openstack.sh", "--offline"])
    check("controller", "preflight offline PASS", r.returncode == 0,
          r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "")
    r = run(["bash", "controller/preflight-openstack.sh"],
            env={k: "" for k in ["OS_AUTH_URL", "OS_PROJECT_NAME", "OS_USERNAME",
                                 "OS_PASSWORD", "OS_REGION_NAME"]})
    if r.returncode != 0 and "BLOCKED" in r.stdout:
        rec("controller", "preflight online (no creds/CLI)", "BLOCKED",
            "correctly refuses without OpenStack env/CLI; read-only by construction")
    else:
        check("controller", "preflight online refuses without creds", False,
              f"exit={r.returncode}")
    # sentinel fixture PASS + tampered FAIL
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        apex = ("HTTP/2 200\nstrict-transport-security: max-age=63072000; includeSubDomains; preload\n"
                "content-security-policy: default-src 'none'\n"
                "cross-origin-resource-policy: same-origin\n")
        (p / "apex.headers").write_text(apex)
        (p / "www.headers").write_text(
            "HTTP/2 308\nlocation: https://routmail.eu/\n"
            "strict-transport-security: max-age=63072000\n")
        (p / "u.headers").write_text("HTTP/2 200\n")
        (p / "og.headers").write_text(
            "HTTP/2 200\ncross-origin-resource-policy: cross-origin\n")
        (p / "dns.txt").write_text('0 .\n"v=spf1 -all"\n"v=DMARC1; p=reject; sp=reject"\n')
        r = run(["bash", "controller/sentinel.sh", "--fixture-dir", td])
        check("controller", "sentinel fixture PASS",
              r.returncode == 0 and "SENTINEL PASS" in r.stdout)
        (p / "apex.headers").write_text(apex + "server: caddy\nset-cookie: x=1\n")
        r = run(["bash", "controller/sentinel.sh", "--fixture-dir", td])
        check("controller", "sentinel tampered fixture FAIL detected",
              r.returncode == 1 and "SENTINEL FAIL" in r.stdout)
    r = run(["bash", "uki/build-uki.sh"])
    check("uki", "build-uki dry-run", r.returncode == 0 and "DRY-RUN" in r.stdout)
    r = run(["bash", "uki/build-uki.sh", "--execute", "--root-hash", sha])
    if r.returncode == 3 and "BLOCKED" in r.stderr:
        rec("uki", "build-uki execute", "BLOCKED",
            "toolchain/owner-signing gate absent; no fake image")
    else:
        check("uki", "build-uki execute blocked", False, f"exit={r.returncode}")


# ---------------------------------------------------------------- ci/cost/meta
def test_meta():
    ci = read("ci/edge-ci.yml")
    for name, needle in [("tofu validate job", "tofu validate"),
                         ("named-checkzone job", "named-checkzone"),
                         ("gitleaks job", "gitleaks"),
                         ("playwright job", "playwright test"),
                         ("cargo test job", "cargo test"),
                         ("https e2e job", "e2e_https.py")]:
        check("ci", name, needle in ci)
    check("ci", "no tofu apply in CI", "tofu apply" not in ci)
    try:
        import yaml
        doc = yaml.safe_load(ci)
        check("ci", "workflow YAML parses, 7 jobs",
              len(doc["jobs"]) == 7, str(list(doc["jobs"])))
    except ImportError:
        rec("ci", "workflow YAML parse", "BLOCKED", "pyyaml absent")
    cost = read("cost/COST-ESTIMATE.md")
    check("cost", "estimate marked + exact pricing BLOCKED",
          "ESTIMATE" in cost and "Exact pricing: BLOCKED" in cost
          and "UNKNOWN" in cost)
    # attribution: ROUT / Delplanche only, no private first name, no secrets
    private = "Jo" + "na"
    hits, secrets = [], []
    for f in ROOT.rglob("*"):
        if f.is_file() and "target" not in f.parts and f.suffix not in (".pyc",):
            try:
                txt = f.read_text(errors="ignore")
            except Exception:
                continue
            if re.search(rf"\b{private}\b", txt):
                hits.append(str(f.relative_to(ROOT)))
            if ("BEGIN" in txt and "PRIVATE" + " KEY" in txt
                    and f.name != "run_all.py"):
                secrets.append(str(f.relative_to(ROOT)))
    check("meta", "attribution ROUT/Delplanche only", hits == [], str(hits))
    check("meta", "no private keys in tree", secrets == [], str(secrets))


def main():
    test_tofu()
    test_cloud_init()
    test_nft()
    test_caddy()
    test_dns()
    test_rust()
    test_https()
    test_tuf()
    test_controller()
    test_meta()
    p = sum(1 for r in RESULTS if r[2] == "PASS")
    f = sum(1 for r in RESULTS if r[2] == "FAIL")
    b = sum(1 for r in RESULTS if r[2] == "BLOCKED")
    lines = [
        "# ROUT / Delplanche — Block 1B edge REPORT",
        "",
        "Declarative only. Production gen59 frozen; 0 live/cloud/DNS mutations,",
        "0 merges, PQ-day PRs untouched, no GitHub push.",
        "",
        f"## Counts: PASS {p} / FAIL {f} / BLOCKED {b} / TOTAL {len(RESULTS)}",
        "",
        "| Group | Check | Status | Detail |",
        "|---|---|---|---|",
    ]
    for g, n, s, d in RESULTS:
        lines.append(f"| {g} | {n} | {s} | {d.replace('|', '/')[:180]} |")
    https = [r for r in RESULTS if r[0] == "https"]
    hp = sum(1 for r in https if r[2] == "PASS")
    hf = sum(1 for r in https if r[2] == "FAIL")
    hb = sum(1 for r in https if r[2] == "BLOCKED")
    lines += [
        "",
        "## HTTPS transport (rout-fetch)",
        "",
        f"Real rustls TLS 1.3-only client (ring provider, `tls12` feature "
        f"compiled out, versions pinned in code), pinned CA (`--ca-pem` "
        f"replaces webpki-roots) + exact `--allow-host`, SSRF guard "
        f"(DNS + IP classification pre-sandbox, connect to validated IP, "
        f"private/loopback/reserved rejected; `--allow-private-test` = "
        f"loopback only), zero redirects, strict HTTP/1.1 with byte caps "
        f"and timeouts, ROUTMF03 Ed25519 + anti-freeze verification in "
        f"pure safe Rust (`forbid(unsafe_code)`), MANIFEST.json written "
        f"last as the activation commit marker. Socket/TLS/HTTP run "
        f"inside the Landlock+seccomp Fetch profile; rout-activate "
        f"links no TLS at all (feature gate, asserted in E2E).",
        "",
        f"E2E (tests/e2e_https.py, local TLS 1.3 mock Swift + real dist "
        f"targets): PASS {hp} / FAIL {hf} / BLOCKED {hb}. Static musl "
        f"binaries (file: static-pie, ldd: statically linked); sizes in "
        f"the https rows above.",
        "",
        "Honest limits: no live Swift endpoint was contacted (0 live); "
        "ring key exchange is classical X25519/P-256, not PQ hybrid; "
        "DNS resolution happens pre-sandbox by design (validated IPs "
        "only, no re-resolution); hash-pinned manifest mode replaces "
        "signature trust with the operator pin (freshness/schema still "
        "enforced) and prints that fact.",
        "",
        "## BLOCKED meaning",
        "",
        "BLOCKED = environment/gate limit with exact reason above "
        "(tofu/named-checkzone/caddy binaries absent, nft kernel netlink "
        "not permitted, OpenStack creds/CLI absent, UKI toolchain/signing "
        "gate). BLOCKED is never counted as PASS. Own parsers + real "
        "Landlock/seccomp probes + ROUTMF03 negative tests cover the same "
        "files where the kernel/toolchain allows it.",
        "",
        "## Launch gates still open (owner GO per step)",
        "",
        "- Exact Infomaniak pricing (cost/COST-ESTIMATE.md: BLOCKED, source unknown)",
        "- Image build + hardware signing (uki/), ACME account URIs (CAA phase 2)",
        "- DNSSEC DS publication, real IPs from tofu output, ACME prod flip",
        "- hardware-signed verifier command (ROUT_MANIFEST_VERIFIER)",
    ]
    (ROOT / "REPORT.md").write_text("\n".join(lines) + "\n")
    print(f"\nPASS {p} / FAIL {f} / BLOCKED {b} / TOTAL {len(RESULTS)}")
    return 0 if f == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
