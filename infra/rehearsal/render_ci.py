"""Render CI probe variants of the rehearsal configs (fail-closed).

The production-shaped configs in this directory bind 443/8443/8200 and read
certificates from /etc/rout-*/pki + /etc/openbao/tls. CI cannot (and must
not) impersonate production, so this renderer produces probe variants that
differ ONLY in: ports, certificate/log/data paths, and (Caddy) explicit
fixture certificates + auto_https redirects off. Every security invariant
(TLS 1.3, X25519MLKEM768 first, mTLS require-and-verify, zero-IP logging,
Private-Token strip, unix-socket upstreams, raft) is asserted
present in both source and rendered output; a missing invariant or an
unexpected substitution count aborts with exit 2 instead of silently
probing a weaker config than the one under review.

Usage: render_ci.py --fixtures DIR --out DIR
  fixtures: output of gen_fixtures.py
  out:      receives envoy-ci.yaml, Caddyfile.ci, openbao-ci.hcl
            (paths inside point at the fixture tree / out tree as given;
            the workflow mounts those trees into the containers at the
            same absolute paths, so no path rewriting happens in docker)
"""
import argparse, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))

ENVOY_INVARIANTS = ["X25519MLKEM768", "TLSv1_3", "protocol: UDP", "h3",
                    "use_remote_address: false", "skip_xff_append: true",
                    "require_client_certificate: true",
                    "/run/rout-app/app.sock", "/run/rout-admin/app.sock",
                    "private-token", "require_sni: true"]
CADDY_INVARIANTS = ["x25519mlkem768", "tls1.3", "h3", "remote_ip delete",
                    "client_ip delete", "require_and_verify",
                    "unix//run/rout-app/app.sock",
                    "unix//run/rout-admin/app.sock", "admin off",
                    "request_header -Private-Token"]
BAO_INVARIANTS = ['storage "raft"', "tls13",
                  "tls_require_and_verify_client_cert = true", "ui = false"]


def sub(text, old, new, count, label):
    found = text.count(old)
    if found != count:
        raise SystemExit(f"FATAL render {label}: expected {count} x "
                         f"{old!r}, found {found}")
    return text.replace(old, new)


def check(text, invariants, label, forbidden=()):
    for needle in invariants:
        if needle not in text:
            raise SystemExit(f"FATAL render {label}: invariant missing: {needle}")
    for needle in forbidden:
        if needle in text:
            raise SystemExit(f"FATAL render {label}: forbidden present: {needle}")


def render_envoy(fixtures, out):
    src = open(os.path.join(HERE, "envoy-single-sovereign.yaml")).read()
    check(src, ENVOY_INVARIANTS, "envoy-src",
          ["%DOWNSTREAM_REMOTE_ADDRESS%", "%REQ(X-FORWARDED-FOR)%"])
    t = src
    # Ports: 443 tcp+udp -> 18443, admin 8443 -> 18444 (unprivileged probe).
    t = sub(t, 'port_value: 443, ipv4_compat: true',
            'port_value: 18443, ipv4_compat: true', 1, "envoy-https-port")
    t = sub(t, 'port_value: 443, protocol: UDP',
            'port_value: 18443, protocol: UDP', 1, "envoy-h3-port")
    t = sub(t, 'port_value: 8443', 'port_value: 18444', 1, "envoy-admin-port")
    # Certificate paths -> fixture tree (mounted at the same path in CI).
    t = sub(t, "/etc/rout-app/pki/cert.pem",
            f"{fixtures}/rout-app/cert.pem", 2, "envoy-app-cert")
    t = sub(t, "/etc/rout-app/pki/key.pem",
            f"{fixtures}/rout-app/key.pem", 2, "envoy-app-key")
    t = sub(t, "/etc/rout-admin/pki/cert.pem",
            f"{fixtures}/rout-admin/cert.pem", 1, "envoy-admin-cert")
    t = sub(t, "/etc/rout-admin/pki/key.pem",
            f"{fixtures}/rout-admin/key.pem", 1, "envoy-admin-key")
    t = sub(t, "/etc/rout-admin/pki/ca.pem",
            f"{fixtures}/rout-admin/ca.pem", 1, "envoy-admin-ca")
    # Log + admin pipe paths -> writable probe tree.
    t = sub(t, "/var/log/rout-app/", f"{out}/logs/", 2, "envoy-logs")
    t = sub(t, "/run/rout-envoy/admin.sock",
            f"{out}/envoy-admin/admin.sock", 1, "envoy-admin-pipe")
    check(t, ENVOY_INVARIANTS, "envoy-ci",
          ["%DOWNSTREAM_REMOTE_ADDRESS%", "%REQ(X-FORWARDED-FOR)%",
           "port_value: 443", "port_value: 8443"])
    return t


def render_caddy(fixtures, out):
    src = open(os.path.join(HERE, "Caddyfile.single-sovereign")).read()
    check(src, CADDY_INVARIANTS, "caddy-src")
    t = src
    # Probe sites on unprivileged ports; no ACME, no :80 redirect listener.
    t = sub(t, "\temail postmaster@delplanche.com\n",
            "\temail postmaster@delplanche.com\n"
            "\tauto_https disable_redirects\n", 1, "caddy-auto-https")
    t = sub(t, "output file /var/log/rout-app/caddy.log",
            f"output file {out}/logs/caddy.log", 1, "caddy-log")
    t = sub(t, "rout.be {\n\ttls {\n",
            "https://rout.be:18453 {\n\ttls "
            f"{fixtures}/rout-app/cert.pem {fixtures}/rout-app/key.pem {{\n",
            1, "caddy-app-site")
    t = sub(t, "rout.dlp.li {\n\ttls {\n",
            "https://rout.dlp.li:18454 {\n\ttls "
            f"{fixtures}/rout-admin/cert.pem {fixtures}/rout-admin/key.pem {{\n",
            1, "caddy-admin-site")
    t = sub(t, "trusted_ca_cert_file /etc/rout-admin/pki/ca.pem",
            f"trusted_ca_cert_file {fixtures}/rout-admin/ca.pem",
            1, "caddy-admin-ca")
    check(t, CADDY_INVARIANTS, "caddy-ci")
    return t


def render_openbao(fixtures, out):
    src = open(os.path.join(HERE, "openbao-raft.hcl")).read()
    check(src, BAO_INVARIANTS, "openbao-src")
    t = src
    t = sub(t, 'api_addr = "https://bao.internal:8200"',
            'api_addr = "https://bao.internal:18200"', 1, "bao-api-addr")
    t = sub(t, 'cluster_addr = "https://bao.internal:8201"',
            'cluster_addr = "https://bao.internal:18201"', 1, "bao-cluster-addr")
    t = sub(t, 'path = "/var/lib/openbao/raft"',
            f'path = "{out}/openbao-data"', 1, "bao-raft-path")
    t = sub(t, 'address = "[::]:8200"',
            'address = "127.0.0.1:18200"', 1, "bao-listener")
    t = sub(t, 'tls_cert_file = "/etc/openbao/tls/cert.pem"',
            f'tls_cert_file = "{fixtures}/openbao/cert.pem"', 1, "bao-cert")
    t = sub(t, 'tls_key_file = "/etc/openbao/tls/key.pem"',
            f'tls_key_file = "{fixtures}/openbao/key.pem"', 1, "bao-key")
    t = sub(t, 'tls_client_ca_file = "/etc/openbao/tls/ca.pem"',
            f'tls_client_ca_file = "{fixtures}/openbao/ca.pem"', 1, "bao-ca")
    check(t, BAO_INVARIANTS, "openbao-ci", ["tls_disable", "disable_mlock = false"])
    return t


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--fixtures", required=True)
    a.add_argument("--out", required=True)
    args = a.parse_args()
    fixtures, out = os.path.abspath(args.fixtures), os.path.abspath(args.out)
    os.makedirs(os.path.join(out, "logs"), exist_ok=True)
    os.makedirs(os.path.join(out, "envoy-admin"), exist_ok=True)
    os.makedirs(os.path.join(out, "openbao-data"), exist_ok=True)
    for name, text in [("envoy-ci.yaml", render_envoy(fixtures, out)),
                       ("Caddyfile.ci", render_caddy(fixtures, out)),
                       ("openbao-ci.hcl", render_openbao(fixtures, out))]:
        with open(os.path.join(out, name), "w") as f:
            f.write(text)
        print(f"rendered {name} ({len(text)} bytes, invariants OK)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
