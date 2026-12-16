"""Generate throwaway rehearsal PKI fixtures (CI/local only, never production).

Creates, under --out (default: ./rehearsal-fixtures):
  ca.pem / ca-key.pem            rehearsal root CA (EC P-256, 2 days)
  rout-app/cert.pem + key.pem    SAN rout.be (+www.rout.be), serverAuth
  rout-admin/cert.pem + key.pem  SAN rout.dlp.li, serverAuth
  rout-admin/ca.pem              copy of ca.pem (admin client-CA trust anchor)
  client/cert.pem + key.pem      CN=rehearsal-operator, clientAuth (mTLS)
  openbao/cert.pem + key.pem     SAN bao.internal (+localhost), serverAuth
  openbao/ca.pem                 copy of ca.pem (client-cert trust anchor)

Real certificates via the openssl CLI: chain verification is run before
exit and any failure is fatal (exit 2). Keys are 0600, directories 0700.
Only fingerprints (SHA-256) are printed; key material never leaves --out.
Production PKI is infra/pki + OpenBao PKI on staging; these fixtures exist
so Envoy/Caddy/OpenBao configs can be validated and probed for real in CI
instead of failing (or worse, being skipped) for lack of certificates.
"""
import argparse, hashlib, os, shutil, subprocess, sys

DAYS = "2"


def run(*args):
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"FATAL: {' '.join(args[:3])}... failed: "
                         f"{r.stderr.strip()[:400]}")


def fingerprint(cert):
    out = subprocess.run(
        ["openssl", "x509", "-in", cert, "-noout", "-fingerprint", "-sha256"],
        check=True, capture_output=True, text=True).stdout.strip()
    return out.split("=", 1)[1]


def make_ca(out):
    ca, key = os.path.join(out, "ca.pem"), os.path.join(out, "ca-key.pem")
    run("openssl", "req", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", key, "-out", ca, "-days", DAYS,
        "-subj", "/CN=rout-rehearsal-ca",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    return ca, key


def make_leaf(out, ca, ca_key, name, cn, sans, eku):
    d = os.path.join(out, name)
    os.makedirs(d, mode=0o700, exist_ok=True)
    cert, key, csr = (os.path.join(d, f) for f in ("cert.pem", "key.pem", "csr.pem"))
    run("openssl", "req", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", key, "-out", csr, "-subj", f"/CN={cn}")
    ext = [f"subjectAltName={sans}"] if sans else []
    ext += [f"extendedKeyUsage={eku}",
            "basicConstraints=critical,CA:FALSE",
            "keyUsage=critical,digitalSignature"]
    # -extfile (not -addext): openssl 3.0 `x509` has no -addext.
    extfile = os.path.join(d, "ext.cnf")
    with open(extfile, "w") as f:
        f.write("[leaf]\n" + "\n".join(ext) + "\n")
    run("openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
        "-CAcreateserial", "-out", cert, "-days", DAYS,
        "-extfile", extfile, "-extensions", "leaf")
    os.unlink(csr)
    os.unlink(extfile)
    os.chmod(key, 0o600)
    return cert


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--out", default="rehearsal-fixtures")
    args = a.parse_args()
    if not shutil.which("openssl"):
        print("FATAL: openssl not found; fixtures cannot be generated",
              file=sys.stderr)
        return 2
    out = os.path.abspath(args.out)
    os.makedirs(out, mode=0o700, exist_ok=True)
    ca, ca_key = make_ca(out)
    os.chmod(ca_key, 0o600)
    certs = {
        "ca": ca,
        "rout-app": make_leaf(out, ca, ca_key, "rout-app", "rout.be",
                              "DNS:rout.be,DNS:www.rout.be", "serverAuth"),
        "rout-admin": make_leaf(out, ca, ca_key, "rout-admin", "rout.dlp.li",
                                "DNS:rout.dlp.li", "serverAuth"),
        "client": make_leaf(out, ca, ca_key, "client", "rehearsal-operator",
                            "", "clientAuth"),
        "openbao": make_leaf(out, ca, ca_key, "openbao", "bao.internal",
                             "DNS:bao.internal,DNS:localhost,IP:127.0.0.1",
                             "serverAuth"),
    }
    # Trust-anchor copies at the exact paths the configs reference.
    for sub in ("rout-admin", "openbao"):
        shutil.copyfile(ca, os.path.join(out, sub, "ca.pem"))
    # Fail closed: every leaf must verify against the rehearsal CA.
    for name, cert in certs.items():
        if name == "ca":
            continue
        v = subprocess.run(["openssl", "verify", "-CAfile", ca, cert],
                           capture_output=True, text=True)
        if v.returncode != 0 or ": OK" not in v.stdout:
            print(f"FATAL: chain verification failed for {name}: "
                  f"{v.stdout} {v.stderr}", file=sys.stderr)
            return 2
        print(f"{name}: sha256={fingerprint(cert)} verify=OK")
    print(f"ca: sha256={fingerprint(ca)}")
    print(f"fixtures in {out} (throwaway, {DAYS} days, keys 0600)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
