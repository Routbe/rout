"""Golf2+3 rehearsal tests. Run: python3 -m pytest infra/tests/test_rehearsal.py
or plain: python3 infra/tests/test_rehearsal.py (stdlib only)."""
import hashlib, os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "rehearsal"))
import shamir, cutover_guard, rollback, soak

HERE = os.path.dirname(__file__)
REH = os.path.join(HERE, "..", "rehearsal")


def test_shamir_3_of_5():
    secret = os.urandom(32)
    shares = shamir.split(secret, 5, 3)
    assert shamir.combine(shares[:3]) == secret
    assert shamir.combine([shares[4], shares[1], shares[2]]) == secret
    assert shamir.combine(shares) == secret
    # 2 shares must NOT reconstruct (wrong value, not the secret)
    assert shamir.combine(shares[:2]) != secret


def test_cutover_1bit_tamper_aborts():
    rows = [(str(i), hashlib.sha256(f"row{i}".encode()).hexdigest())
            for i in range(5000)]
    assert cutover_guard.compare(rows, list(rows))["decision"] == "GO"
    tampered = list(rows)
    pk, h = tampered[4242]
    flipped = bytes([bytes.fromhex(h)[0] ^ 1]) + bytes.fromhex(h)[1:]  # 1 bit
    tampered[4242] = (pk, flipped.hex())
    v = cutover_guard.compare(rows, tampered)
    assert v["decision"] == "ABORT" and v["drift_pks"] == ["4242"]
    missing = rows[:-1]
    assert cutover_guard.compare(rows, missing)["decision"] == "ABORT"


def test_rpo_rto_and_wipe():
    m = {"incident_epoch": 10000, "wal_archived_until_epoch": 9970,
         "restore_done_epoch": 11800}
    r = cutover_guard.rpo_rto(m)
    assert r == {"rpo_seconds": 30, "rto_seconds": 1800,
                 "rpo_ok": True, "rto_ok": True}
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(b"x" * 4096); path = f.name
    w = cutover_guard.wipe_file(path)
    assert w["absent_after"] and w["wiped_bytes"] == 4096


def test_rollback_fail_closed():
    assert rollback.decide({})["decision"] == "ROLLBACK"
    full = {"gates_pass": True, "passkey_200": True, "soak_go": True,
            "merkle_zero_drift": True}
    assert rollback.decide(full)["decision"] == "STAY"
    full["soak_go"] = False
    assert rollback.decide(full)["decision"] == "ROLLBACK"


def test_zero_ip_and_leak_slope():
    with tempfile.NamedTemporaryFile("w", delete=False) as f:
        f.write('{"path":"/","status":200}\n{"remote":"203.0.113.7"}\n')
        path = f.name
    hits = soak.zero_ip_scan(path)
    assert len(hits) == 1 and hits[0]["line"] == 2
    samples = [(t * 3600, {"rss_kb": 100000 + t * 20480, "fds": 50})
               for t in range(5)]
    assert abs(soak.leak_slope(samples, "rss_kb") - 20480) < 1
    assert soak.leak_slope(samples, "fds") == 0


def test_config_invariants():
    envoy = open(os.path.join(REH, "envoy-single-sovereign.yaml")).read()
    for needle in ["X25519MLKEM768", "TLSv1_3", "protocol: UDP", "h3",
                   "use_remote_address: false", "skip_xff_append: true",
                   "require_client_certificate: true",
                   "/run/rout-app/app.sock", "/run/rout-admin/app.sock",
                   "private-token"]:
        assert needle in envoy, needle
    assert "%DOWNSTREAM_REMOTE_ADDRESS%" not in envoy
    assert "%REQ(X-FORWARDED-FOR)%" not in envoy
    caddy = open(os.path.join(REH, "Caddyfile.single-sovereign")).read()
    for needle in ["x25519mlkem768", "tls1.3", "h3", "remote_ip delete",
                   "require_and_verify", "unix//run/rout-app/app.sock",
                   "unix//run/rout-admin/app.sock"]:
        assert needle in caddy, needle
    bao = open(os.path.join(REH, "openbao-raft.hcl")).read()
    for needle in ['storage "raft"', "tls13",
                   "tls_require_and_verify_client_cert = true"]:
        assert needle in bao, needle
    for unit, other in [("rout-app.service", "rout-admin"),
                        ("rout-admin.service", "rout-app")]:
        text = open(os.path.join(REH, unit)).read()
        assert "NoNewPrivileges=true" in text
        assert f"InaccessiblePaths=/run/{other}" in text



def test_zero_ip_ignores_timestamps():
    # Real Envoy access-log lines carry ISO timestamps whose HH:MM:SS
    # matches a naive IPv6 pattern; they must not false-positive, while
    # a real IPv6 address still must be caught.
    with tempfile.NamedTemporaryFile("w", delete=False) as f:
        f.write('{"ts":"2026-12-16T00:00:00.000Z","status":200}\n')
        f.write('{"remote":"2001:db8::1"}\n')
        path = f.name
    hits = soak.zero_ip_scan(path)
    assert hits == [{"line": 2, "match": "2001:db8::1"}], hits


def test_image_pins_match_workflow():
    # images.lock.json is the pin source of truth; the workflow must use
    # exactly those digest-pinned references (no floating tags, no drift,
    # no failure-swallowing), and actions must be SHA-pinned.
    import json, re
    lock = json.load(open(os.path.join(REH, "images.lock.json")))
    assert lock["platform"] == "linux/amd64"
    refs = {i["name"]: i["reference"] for i in lock["images"]}
    assert set(refs) == {"envoy", "caddy", "openbao"}
    for img in lock["images"]:
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", img["digest"]), img
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", img["index_digest"]), img
        assert img["digest"] != img["index_digest"], img
        assert img["reference"].endswith("@" + img["digest"]), img
    wf = open(os.path.join(HERE, "..", "..", ".github", "workflows",
                           "rehearsal.yml")).read()
    for ref in refs.values():
        assert ref in wf, f"workflow missing pinned reference {ref}"
    assert "|| echo" not in wf, "workflow must fail closed, not swallow"
    assert "latest" not in wf
    for use in re.findall(r"uses:\s*(\S+)", wf):
        assert re.search(r"@[0-9a-f]{40}$", use), f"action not SHA-pinned: {use}"
    # Envoy >= 1.40 is required for X25519MLKEM768 (infra/edge/envoy.yaml);
    # the rehearsal pin must never regress below it.
    envoy_tag = [i["tag"] for i in lock["images"] if i["name"] == "envoy"][0]
    major_minor = tuple(int(x) for x in envoy_tag.lstrip("v").split(".")[:2])
    assert major_minor >= (1, 40), envoy_tag


def test_fixtures_and_render():
    # Real fixture generation (openssl) + real render with invariant
    # asserts; rendered configs must keep every security invariant and
    # point at the fixture tree.
    import shutil, subprocess
    assert shutil.which("openssl"), "openssl required for fixture generation"
    with tempfile.TemporaryDirectory() as td:
        fixtures, out = os.path.join(td, "fixtures"), os.path.join(td, "probe")
        subprocess.run([sys.executable, os.path.join(REH, "gen_fixtures.py"),
                        "--out", fixtures], check=True,
                       capture_output=True, text=True)
        for rel in ["ca.pem", "rout-app/cert.pem", "rout-app/key.pem",
                    "rout-admin/cert.pem", "rout-admin/ca.pem",
                    "client/cert.pem", "openbao/cert.pem", "openbao/ca.pem"]:
            assert os.path.exists(os.path.join(fixtures, rel)), rel
        key_mode = os.stat(os.path.join(fixtures, "rout-app/key.pem")).st_mode
        assert key_mode & 0o077 == 0, oct(key_mode)
        subprocess.run([sys.executable, os.path.join(REH, "render_ci.py"),
                        "--fixtures", fixtures, "--out", out], check=True,
                       capture_output=True, text=True)
        envoy = open(os.path.join(out, "envoy-ci.yaml")).read()
        for needle in ["X25519MLKEM768", "require_client_certificate: true",
                       "port_value: 18443", "port_value: 18444",
                       fixtures + "/rout-app/cert.pem",
                       "x-forwarded-for"]:
            assert needle in envoy, needle
        assert "port_value: 443" not in envoy
        caddy = open(os.path.join(out, "Caddyfile.ci")).read()
        for needle in ["x25519mlkem768", "require_and_verify",
                       "https://rout.be:18453", "https://rout.dlp.li:18454",
                       "auto_https disable_redirects"]:
            assert needle in caddy, needle
        bao = open(os.path.join(out, "openbao-ci.hcl")).read()
        for needle in ['storage "raft"',
                       "tls_require_and_verify_client_cert = true",
                       "127.0.0.1:18200"]:
            assert needle in bao, needle
        assert "tls_disable" not in bao
        # OpenBao harness render-only mode agrees, without docker.
        import json as _json
        lock = _json.load(open(os.path.join(REH, "images.lock.json")))
        ref = [i["reference"] for i in lock["images"]
               if i["name"] == "openbao"][0]
        subprocess.run([sys.executable,
                        os.path.join(REH, "openbao_rehearsal.py"),
                        "--fixtures", fixtures, "--out", out,
                        "--image", ref, "--render-only"], check=True,
                       capture_output=True, text=True)
        # Unpinned image references are refused before docker is invoked.
        bad = subprocess.run([sys.executable,
                              os.path.join(REH, "openbao_rehearsal.py"),
                              "--fixtures", fixtures, "--out", out,
                              "--image", "openbao/openbao:2.7.3",
                              "--render-only"],
                             capture_output=True, text=True)
        assert bad.returncode == 2, bad


def test_rollback_execute_refused():
    import subprocess
    r = subprocess.run([sys.executable, os.path.join(REH, "rollback.py"),
                        "--execute"], capture_output=True, text=True)
    assert r.returncode == 3 and "REFUSED" in r.stderr, r


if __name__ == "__main__":
    for name, fn in sorted(dict(globals()).items()):
        if name.startswith("test_"):
            fn(); print(f"PASS {name}")
    print("ALL PASS")
