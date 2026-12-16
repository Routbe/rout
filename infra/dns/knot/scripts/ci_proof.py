#!/usr/bin/env python3
"""Echte Knot-proof in CI (geen mocks, fail-closed).

Draait met efemere sleutels in echte cznic/knot-containers:
 1. kzonecheck op beide zone-templates.
 2. Offline-KSK-ceremonie per zone: KSK alleen op de KSK-side
    (keymgr generate), ZSK-pregenerate op de primary, KSR -> sign-ksr
    -> validate-skr -> import-skr. De KSK-private-key komt nooit in
    de primary-container (aparte mounts, gecontroleerd).
 3. Hidden primary tekent (alg 15, NSEC3 0-iter/leeg-zout), secondary
    haalt de getekende zone op via XoT-AXFR (TSIG + cert-pin).
 4. Validatie: DNSKEY-flags/alg, NSEC3PARAM, CDS/CDNSKEY, CAA/TLSA via
    de secondary, RRSIG-inception/expiry-venster, ldns-verify-zone op
    de getekende zone + tamper-negatief (moet falen), delv-keten met
    de KSK als trust anchor (positief + NXDOMAIN/NSEC3), AXFR zonder
    TSIG moet geweigerd worden.
 5. IXFR-pad: serial-bump + nieuw record op primary, NOTIFY, secondary
    convergeert en serveert het nieuwe record getekend.

Elke mislukte stap = exit != 0. Er is geen GAP-echo-met-exit-0.
Vereist: docker, openssl, dig/delv (dnsutils), ldns-verify-zone.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ZONES = ("rout.be", "rout.dlp.li")
EVIDENCE = {"steps": []}


def run(cmd, check=True, capture=True, **kw):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    r = subprocess.run([str(c) for c in cmd], text=True,
                       capture_output=capture, **kw)
    if capture and r.stdout:
        print(r.stdout[-4000:])
    if capture and r.stderr:
        print(r.stderr[-4000:], file=sys.stderr)
    if check and r.returncode != 0:
        raise SystemExit(f"FAIL ({r.returncode}): {' '.join(str(c) for c in cmd)}")
    return r


def step(name, detail=""):
    EVIDENCE["steps"].append({"step": name, "detail": detail, "ok": True})
    print(f"== STEP OK: {name} {detail}", flush=True)


def must(cond, msg):
    if not cond:
        raise SystemExit(f"FAIL: {msg}")


class Proof:
    def __init__(self, image, work):
        self.image = image
        self.work = Path(work)
        self.tsig_secret = base64.b64encode(secrets.token_bytes(32)).decode()
        self.net = "rout-dns-ci"
        self.primary_ip, self.secondary_ip = "172.30.0.10", "172.30.0.11"

    # --- container helpers -------------------------------------------------
    def knot_tool(self, mounts, args, check=True):
        """Eenmalige Knot-tool; mounts = [(host, container)] — strikt
        gescheiden: de KSK-side ziet de primary-mount nooit en omgekeerd."""
        cmd = ["docker", "run", "--rm", "--user", "0"]
        for host, cont in mounts:
            cmd += ["-v", f"{host}:{cont}"]
        return run(cmd + ["--entrypoint", args[0], self.image, *args[1:]],
                   check=check)

    def exec_in(self, container, args, check=True):
        return run(["docker", "exec", container, *args], check=check)

    def query(self, port, name, rtype, extra=()):
        r = run(["dig", "@127.0.0.1", "-p", str(port), name, rtype,
                 "+dnssec", "+noall", "+answer", "+comments", *extra],
                check=False)
        return r.stdout

    def wait_soa(self, port, zone, serial=None, timeout=90):
        deadline = time.time() + timeout
        last = ""
        while time.time() < deadline:
            last = self.query(port, zone, "SOA")
            m = re.search(r"SOA\s+\S+\s+\S+\s+(\d+)", last)
            if m and (serial is None or int(m.group(1)) >= serial):
                return int(m.group(1))
            time.sleep(2)
        raise SystemExit(f"FAIL: SOA {zone} op poort {port} niet (serial>={serial}): {last}")

    # --- opbouw ------------------------------------------------------------
    def certs(self):
        d = self.work / "certs"
        d.mkdir(parents=True, exist_ok=True)
        pins = {}
        for name in ("primary", "secondary"):
            run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes",
                 "-keyout", d / f"{name}-key.pem", "-out", d / f"{name}-cert.pem",
                 "-days", "2", "-subj", f"/CN={name}.rout.be",
                 "-addext", f"subjectAltName=DNS:{name}.rout.be"])
            pub = subprocess.run(
                ["openssl", "x509", "-in", str(d / f"{name}-cert.pem"),
                 "-pubkey", "-noout"], capture_output=True, text=True, check=True).stdout
            der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"],
                                 input=pub.encode(), capture_output=True, check=True).stdout
            pins[name] = base64.b64encode(hashlib.sha256(der).digest()).decode()
        step("xot-certs", "efemere Ed25519-certs + SPKI-pins gegenereerd")
        return pins

    def render(self, pins):
        w = self.work
        for side in ("primary", "secondary", "ksk"):
            (w / side / "storage/zones").mkdir(parents=True, exist_ok=True)
            (w / side / "run").mkdir(parents=True, exist_ok=True)
        (w / "primary/zones").mkdir(parents=True, exist_ok=True)
        for z in ZONES:
            (w / f"primary/zones/{z}.zone").write_text(
                (ROOT / f"zones/{z}.zone").read_text())
        common = [f"TSIG_SECRET_SECONDARY1={self.tsig_secret}"]
        render = [sys.executable, ROOT / "scripts/render.py", "--mode", "ci"]
        run(render + ["--out", w / "primary"] +
            [f"--set={s}" for s in common + [
                "LISTEN=0.0.0.0@5353", "LISTEN_TLS=0.0.0.0@8853",
                "CERT_FILE=/work/certs/primary-cert.pem",
                "KEY_FILE=/work/certs/primary-key.pem",
                "RUNDIR=/work/primary/run", "STORAGE=/work/primary/storage",
                "ZONE_DIR=/work/primary/zones",
                f"SECONDARY1_ADDR={self.secondary_ip}@8853",
                f"SECONDARY1_IP={self.secondary_ip}",
                f"SECONDARY1_PIN={pins['secondary']}"]] +
            [ROOT / "config/knot-hidden-primary.conf"])
        run(render + ["--out", w / "secondary"] +
            [f"--set={s}" for s in common + [
                "LISTEN=0.0.0.0@5353", "LISTEN_TLS=0.0.0.0@8853",
                "CERT_FILE=/work/certs/secondary-cert.pem",
                "KEY_FILE=/work/certs/secondary-key.pem",
                "RUNDIR=/work/secondary/run", "STORAGE=/work/secondary/storage",
                f"PRIMARY_ADDR={self.primary_ip}@8853",
                f"PRIMARY_IP={self.primary_ip}",
                f"PRIMARY_PIN={pins['primary']}"]] +
            [ROOT / "config/knot-secondary.conf"])
        run(render + ["--out", w / "ksk", "--set=STORAGE=/work/ksk/storage",
                      ROOT / "config/knot-ksk-offline.conf"])
        step("render", "3 configs gerenderd (ci-mode, tokens volledig)")

    def zonecheck(self):
        for z in ZONES:
            self.knot_tool([(self.work / "primary/zones", "/work")],
                           ["kzonecheck", "-o", z, f"/work/{z}.zone"])
        step("kzonecheck", "beide zone-templates syntactisch+semantisch ok")

    def ceremony(self):
        """Offline KSK: KSK-side en ZSK-side zien elkaars private keys nooit."""
        w = self.work
        (w / "exchange").mkdir(exist_ok=True)
        ksk_mounts = [(w / "ksk", "/work/ksk"), (w / "exchange", "/work/exchange")]
        zsk_mounts = [(w / "primary", "/work/primary"),
                      (w / "exchange", "/work/exchange")]
        for z in ZONES:
            # KSK alleen op de KSK-side mount.
            self.knot_tool(ksk_mounts, ["keymgr", "-c", "/work/ksk/knot-ksk-offline.conf",
                               z, "generate", "algorithm=ed25519", "ksk=yes",
                               "zsk=no", "publish=-1h", "active=-1h"])
            # ZSKs pregenereren op de primary (ZSK-side).
            self.knot_tool(zsk_mounts, ["keymgr", "-c", "/work/primary/knot-hidden-primary.conf",
                               z, "pregenerate", "+180d"])
            ksr = self.knot_tool(
                zsk_mounts, ["keymgr", "-c", "/work/primary/knot-hidden-primary.conf",
                    z, "generate-ksr", "+0", "+180d"]).stdout
            must("DNSKEY" in ksr, f"{z}: KSR zonder DNSKEY")
            (w / f"exchange/{z}.ksr").write_text(ksr)
            skr = self.knot_tool(
                ksk_mounts, ["keymgr", "-c", "/work/ksk/knot-ksk-offline.conf",
                    z, "sign-ksr", f"/work/exchange/{z}.ksr"]).stdout
            must("RRSIG" in skr, f"{z}: SKR zonder RRSIG")
            (w / f"exchange/{z}.skr").write_text(skr)
            self.knot_tool(zsk_mounts, ["keymgr", "-c", "/work/primary/knot-hidden-primary.conf",
                               z, "validate-skr", f"/work/exchange/{z}.skr"])
            self.knot_tool(zsk_mounts, ["keymgr", "-c", "/work/primary/knot-hidden-primary.conf",
                               z, "import-skr", f"/work/exchange/{z}.skr"])
            ds = self.knot_tool(ksk_mounts, ["keymgr", "-c", "/work/ksk/knot-ksk-offline.conf",
                                    z, "ds"]).stdout
            must(re.search(r"\b15\s+2\s+[0-9A-Fa-f]{64}\b", ds),
                 f"{z}: geen DS alg15/digest2 uit ceremonie: {ds}")
            EVIDENCE.setdefault("ds", {})[z] = ds.strip().splitlines()
            step(f"ceremony-{z}", "KSK offline, KSR->SKR->import ok, DS alg15/2")
        # Bewijs dat de primary-mount geen KSK-private-key bevat: alleen
        # ZSK-pem's onder primary/storage/keys, KSK-pem alleen onder ksk/.
        prim_keys = list((w / "primary/storage/keys").glob("*.pem"))
        ksk_keys = list((w / "ksk/storage/keys").glob("*.pem"))
        must(prim_keys and ksk_keys, "keystore-pem's ontbreken")
        must(not ({p.name for p in prim_keys} & {p.name for p in ksk_keys}),
             "KSK- en ZSK-keystore delen een sleutelbestand")
        step("key-separation", f"primary {len(prim_keys)} ZSK-pem(s), "
                                f"ksk-side {len(ksk_keys)} KSK-pem(s), disjunct")

    def start(self):
        run(["docker", "network", "create", "--subnet", "172.30.0.0/24",
             self.net], check=False)
        for name, ip, hostport in (("knot-primary", self.primary_ip, 15353),
                                   ("knot-secondary", self.secondary_ip, 25353)):
            side = name.split("-")[1]
            run(["docker", "run", "-d", "--name", name, "--user", "0",
                 "--network", self.net, "--ip", ip,
                 "-p", f"127.0.0.1:{hostport}:5353/udp",
                 "-p", f"127.0.0.1:{hostport}:5353/tcp",
                 "-v", f"{self.work}/{side}:/work/{side}",
                 "-v", f"{self.work}/certs:/work/certs",
                 "--entrypoint", "knotd",
                 self.image, "-c", f"/work/{side}/knot-"
                 + ("hidden-primary" if side == "primary" else "secondary")
                 + ".conf"])
        for z in ZONES:
            self.wait_soa(15353, z)
        step("primary-up", "hidden primary serveert beide zones getekend")
        for z in ZONES:
            s = self.wait_soa(25353, z)
            step(f"axfr-xot-{z}", f"secondary gesynct via XoT, serial {s}")

    def validate(self):
        now = datetime.now(timezone.utc)
        for z in ZONES:
            dnskey = self.query(25353, z, "DNSKEY")
            must(re.search(r"DNSKEY\s+257\s+3\s+15\s", dnskey),
                 f"{z}: geen KSK (257/alg15) op secondary:\n{dnskey}")
            must(re.search(r"DNSKEY\s+256\s+3\s+15\s", dnskey),
                 f"{z}: geen ZSK (256/alg15) op secondary:\n{dnskey}")
            nsec3 = self.query(25353, z, "NSEC3PARAM")
            must(re.search(r"NSEC3PARAM\s+1\s+0\s+0\s+-", nsec3),
                 f"{z}: NSEC3PARAM != '1 0 0 -' (RFC 9276):\n{nsec3}")
            for rt in ("CDS", "CDNSKEY", "CAA", "TLSA"):
                name = f"_443._tcp.{z}" if rt == "TLSA" else z
                out = self.query(25353, name, rt)
                must(rt in out and "RRSIG" in out,
                     f"{z}: {rt} ontbreekt/ongetekend op secondary:\n{out}")
            step(f"signed-records-{z}",
                 "KSK+ZSK alg15, NSEC3 1/0/0/-, CDS/CDNSKEY/CAA/TLSA+RRSIG")

            # Getekende zone dumpen en volledig verifiëren.
            dump = self.exec_in("knot-primary",
                                ["knotc", "-c", "/work/primary/knot-hidden-primary.conf",
                                 "zone-read", z]).stdout
            dump = "\n".join(l for l in dump.splitlines()
                             if " RRSIG " in l or " IN " in l) + "\n"
            signed = self.work / f"{z}.signed.zone"
            signed.write_text(dump)
            must("RRSIG" in dump and "NSEC3" in dump, f"{z}: dump ongetekend")
            run(["ldns-verify-zone", "-o", z, signed])
            step(f"ldns-verify-{z}", "alle RRSIGs verifiëren tegen DNSKEY-set")
            # Tamper-negatief: 1 cijfer in een A-record omklappen moet falen.
            tampered = re.sub(r"192\.0\.2\.(\d+)", r"192.0.2.9\1", dump, count=1)
            must(tampered != dump, f"{z}: tamper-fixture leeg")
            (self.work / f"{z}.tampered.zone").write_text(tampered)
            r = run(["ldns-verify-zone", "-o", z,
                     self.work / f"{z}.tampered.zone"], check=False)
            must(r.returncode != 0, f"{z}: ldns-verify-zone accepteerde tamper!")
            step(f"tamper-negative-{z}", "gemuteerde zone wordt geweigerd")

            # RRSIG-venster: inception < nu < expiry-7d, alg 15.
            sigs = re.findall(r"RRSIG\s+\S+\s+15\s+\d+\s+\d+\s+(\d{14})\s+(\d{14})", dump)
            must(len(sigs) >= 10, f"{z}: te weinig RRSIGs ({len(sigs)})")
            for exp, inc in sigs:
                e = datetime.strptime(exp, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
                i = datetime.strptime(inc, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
                must(i <= now, f"{z}: RRSIG inception in toekomst {inc}")
                must((e - now).days >= 7, f"{z}: RRSIG expiry te dichtbij {exp}")
            step(f"rrsig-window-{z}", f"{len(sigs)} RRSIGs alg15, expiry >= +7d")

            # delv-keten met alleen de KSK als trust anchor.
            ksk_line = next(l for l in dnskey.splitlines()
                            if re.search(r"DNSKEY\s+257\s+3\s+15\s", l))
            anchor = self.work / f"{z}.anchor"
            anchor.write_text(ksk_line.split("IN", 1)[0].strip()
                              + " IN " + ksk_line.split("IN", 1)[1].strip() + "\n")
            r = run(["delv", "@127.0.0.1", "-p", "25353", "-a", anchor,
                     f"+root={z}", z, "A"], check=False)
            must("fully validated" in r.stdout,
                 f"{z}: delv niet fully validated:\n{r.stdout}{r.stderr}")
            r = run(["delv", "@127.0.0.1", "-p", "25353", "-a", anchor,
                     f"+root={z}", f"bestaat-niet.{z}", "A"], check=False)
            must("fully validated" in r.stdout and "NXDOMAIN" in r.stdout,
                 f"{z}: delv NXDOMAIN/NSEC3 niet gevalideerd:\n{r.stdout}{r.stderr}")
            step(f"delv-chain-{z}", "A + NXDOMAIN/NSEC3 fully validated vanaf KSK")

        # AXFR zonder TSIG moet geweigerd worden (geen zone-lek).
        r = run(["dig", "@127.0.0.1", "-p", "15353", "rout.be", "AXFR",
                 "+tcp", "+time=5", "+tries=1"], check=False)
        must("XFR size" not in r.stdout and "SOA" not in r.stdout.split("ANSWER")[-1],
             f"AXFR zonder TSIG lekte zone:\n{r.stdout}")
        step("axfr-unauth-negative", "AXFR zonder TSIG/XoT geweigerd")
        # AXFR mét TSIG over TLS (XoT) moet wél werken.
        r = self.exec_in("knot-secondary",
                         ["kdig", f"@{self.primary_ip}", "-p", "8853", "+tls",
                          "-y", f"hmac-sha256:xfr-secondary1.rout.be:{self.tsig_secret}",
                          "rout.be", "AXFR"], check=False)
        must("SOA" in r.stdout and "RRSIG" in r.stdout,
             f"XoT-AXFR met TSIG faalde:\n{r.stdout}{r.stderr}")
        step("axfr-xot-tsig", "handmatige XoT-AXFR met TSIG levert getekende zone")

    def ixfr(self):
        zone_file = self.work / "primary/zones/rout.be.zone"
        text = zone_file.read_text()
        serial = int(re.search(r"(\d{10})\s*;\s*serial", text).group(1))
        zone_file.write_text(text.replace(str(serial), str(serial + 1))
                             + '\nci-probe IN TXT "ixfr-proof"\n')
        self.exec_in("knot-primary",
                     ["knotc", "-c", "/work/primary/knot-hidden-primary.conf",
                      "zone-reload", "rout.be"])
        self.wait_soa(25353, "rout.be", serial=serial + 1)
        out = self.query(25353, "ci-probe.rout.be", "TXT")
        must("ixfr-proof" in out and "RRSIG" in out,
             f"IXFR-update niet getekend op secondary:\n{out}")
        logs = run(["docker", "logs", "knot-secondary"], check=False)
        EVIDENCE["secondary_transfer_log"] = [
            l for l in (logs.stdout + logs.stderr).splitlines()
            if re.search(r"IXFR|AXFR|NOTIFY|updated", l)][-10:]
        step("ixfr-update", f"serial {serial}->{serial+1}, NOTIFY+transfer, "
                            "nieuw record getekend op secondary")

    def cleanup(self):
        for c in ("knot-primary", "knot-secondary"):
            run(["docker", "logs", c], check=False)
            run(["docker", "rm", "-f", c], check=False)
        run(["docker", "network", "rm", self.net], check=False)

    def main(self):
        self.work.mkdir(parents=True, exist_ok=True)
        run(["docker", "run", "--rm", "--entrypoint", "sh", self.image, "-c",
             "knotd -V && keymgr -V && kzonecheck -V && kdig -V"])
        step("image", self.image)
        try:
            pins = self.certs()
            self.render(pins)
            self.zonecheck()
            self.ceremony()
            self.start()
            self.validate()
            self.ixfr()
        finally:
            self.cleanup()
        EVIDENCE["result"] = "PASS"
        (self.work / "evidence.json").write_text(json.dumps(EVIDENCE, indent=2))
        print(json.dumps(EVIDENCE, indent=2))
        return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--work", required=True)
    a = ap.parse_args()
    sys.exit(Proof(a.image, a.work).main())
