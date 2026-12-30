#!/usr/bin/env python3
"""ROUT / Delplanche — generate per-role cloud-init / nftables / Caddy templates.

Deterministic: same input -> byte-identical output. Templates are committed
next to this generator; validators check the generated files, not this script.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROLES = {
    # role: (public tcp, public udp, upstream tcp from edge/core, egress tcp ports)
    "edge": ([80, 443], [443], [], [443, 8443]),
    "core": ([], [], [8443], [8443, 9000]),
    "admin": ([], [], [8443], [8443]),
    "mail": ([25, 465, 587, 993], [], [8443], [25, 9000]),
    "post": ([], [], [8443], [587]),
    "connectors": ([], [], [8443], [443]),
    "worm": ([], [], [9000], []),
}

CLOUD_INIT = """#cloud-config
# ROUT / Delplanche — role {role} (blueprint template, rendered by OpenTofu)
hostname: ${{hostname}}
manage_etc_hosts: true
# Zero-SSH by construction: no users, no keys, password auth off, root locked.
users: []
disable_root: true
ssh_pwauth: false
ssh_deletekeys: true
package_update: false
package_upgrade: false
# Image is digest-pinned and pre-hardened (mirror+Cosign+SBOM gate); cloud-init
# only applies identity + fail-closed sysctl/nft, it never fetches code.
write_files:
  - path: /etc/rout/role
    permissions: "0444"
    content: |
      role={role}
      project=${{project_name}}
  - path: /etc/sysctl.d/99-rout-hardening.conf
    permissions: "0444"
    content: |
      kernel.kptr_restrict=2
      kernel.dmesg_restrict=1
      kernel.unprivileged_bpf_disabled=1
      net.ipv4.conf.all.rp_filter=1
      net.ipv4.conf.all.accept_redirects=0
      net.ipv4.conf.all.send_redirects=0
      net.ipv6.conf.all.accept_redirects=0
      net.ipv4.tcp_syncookies=1
      fs.protected_hardlinks=1
      fs.protected_symlinks=1
runcmd:
  - [sysctl, --system]
  - [systemctl, mask, ssh.service]
  - [systemctl, mask, sshd.service]
  - [nft, -f, /etc/nftables-rout-{role}.nft]
  - [systemctl, enable, --now, rout-gitops-pull.service]
final_message: "ROUT {role} bootstrap done (no SSH, no inbound except declared ports)"
"""

def nft(role, pub_tcp, pub_udp, upstream, egress):
    lines = [
        f"# ROUT / Delplanche — nftables role {role} (blueprint; second layer behind Neutron SG)",
        "flush ruleset",
        "table inet rout {",
        "  chain input {",
        "    type filter hook input priority 0; policy drop;",
        "    ct state invalid drop",
        "    ct state established,related accept",
        '    iifname "lo" accept',
        "    ip protocol icmp icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 10/second accept",
        "    ip6 nexthdr icmpv6 icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } limit rate 10/second accept",
    ]
    if pub_tcp:
        ports = ", ".join(str(p) for p in pub_tcp)
        lines.append(f"    tcp dport {{ {ports} }} ct state new limit rate 200/second accept")
    if pub_udp:
        ports = ", ".join(str(p) for p in pub_udp)
        lines.append(f"    udp dport {{ {ports} }} ct state new limit rate 200/second accept")
    for p in upstream:
        lines.append(f"    tcp dport {p} ct state new accept  # upstream only; Neutron SG restricts source group")
    lines += [
        "    counter drop",
        "  }",
        "  chain forward {",
        "    type filter hook forward priority 0; policy drop;",
        "  }",
        "  chain output {",
        "    type filter hook output priority 0; policy drop;",
        "    ct state invalid drop",
        "    ct state established,related accept",
        '    oifname "lo" accept',
        "    # SSRF / metadata: never reachable, even if app policy regresses",
        "    ip daddr 169.254.169.254 drop",
        "    ip daddr 169.254.170.2 drop",
        "    ip6 daddr fd00:ec2::254 drop",
        "    udp dport 53 accept  # designated resolver only (SG + resolver config)",
        "    tcp dport 53 accept",
        "    udp dport 123 accept  # NTP",
    ]
    if egress:
        ports = ", ".join(str(p) for p in egress)
        lines.append(f"    tcp dport {{ {ports} }} ct state new accept")
    lines += ["    counter drop", "  }", "}", ""]
    return "\n".join(lines)

CADDY_COMMON = """# ROUT / Delplanche — Caddy {role} (blueprint template)
{{
    admin off
    auto_https on
    servers {{
        protocols h1 h2 h3
    }}
}}
(security_headers) {{
    header {{
        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
        Content-Security-Policy "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "no-referrer"
        Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()"
        Cross-Origin-Opener-Policy "same-origin"
        Cross-Origin-Embedder-Policy "require-corp"
        Cross-Origin-Resource-Policy "same-origin"
        -Server
    }}
}}
"""

CADDY_SITES = {
    "edge": """
rout.be, www.rout.be {
    import security_headers
    # Static apex: 0 cookies, 0 tokens, 0 external resources.
    header Set-Cookie ""
    root * /srv/rout-web-public
    file_server
    encode zstd gzip
}
routmail.eu, routpost.eu {
    import security_headers
    # Fase 1 defensive: path/query-stripped 308 to apex, 0 IP logging.
    redir https://rout.be/ 308
}
id.rout.be {
    import security_headers
    # Account & Security Command Center: __Host- cookies, SameSite=Strict (app sets).
    reverse_proxy core-upstream:8443 {
        transport http { tls_client_auth /etc/rout/mtls/edge.crt /etc/rout/mtls/edge.key }
    }
}
app.rout.be {
    import security_headers
    reverse_proxy core-upstream:8443 {
        transport http { tls_client_auth /etc/rout/mtls/edge.crt /etc/rout/mtls/edge.key }
    }
}
app.routmail.eu {
    import security_headers
    reverse_proxy mail-upstream:8443 {
        transport http { tls_client_auth /etc/rout/mtls/edge.crt /etc/rout/mtls/edge.key }
    }
}
app.routpost.eu {
    import security_headers
    reverse_proxy post-upstream:8443 {
        transport http { tls_client_auth /etc/rout/mtls/edge.crt /etc/rout/mtls/edge.key }
    }
}
rout.dlp.li {
    import security_headers
    # Admin: mTLS client certificate required at the edge, FIDO2 at the app.
    tls {
        client_auth { mode require_and_verify; trusted_ca_cert_file /etc/rout/mtls/admin-ca.pem }
    }
    reverse_proxy admin-upstream:8443 {
        transport http { tls_client_auth /etc/rout/mtls/edge.crt /etc/rout/mtls/edge.key }
    }
}
""",
    "core": """
:8443 {
    import security_headers
    tls /etc/rout/mtls/core.crt /etc/rout/mtls/core.key {
        client_auth { mode require_and_verify; trusted_ca_cert_file /etc/rout/mtls/edge-ca.pem }
    }
    reverse_proxy 127.0.0.1:8080
}
""",
    "admin": """
:8443 {
    import security_headers
    tls /etc/rout/mtls/admin.crt /etc/rout/mtls/admin.key {
        client_auth { mode require_and_verify; trusted_ca_cert_file /etc/rout/mtls/edge-ca.pem }
    }
    reverse_proxy 127.0.0.1:8080
}
""",
    "mail": """
app.routmail.eu:8443 {
    import security_headers
    tls /etc/rout/mtls/mail.crt /etc/rout/mtls/mail.key {
        client_auth { mode require_and_verify; trusted_ca_cert_file /etc/rout/mtls/edge-ca.pem }
    }
    reverse_proxy 127.0.0.1:8080
}
""",
    "post": """
app.routpost.eu:8443 {
    import security_headers
    tls /etc/rout/mtls/post.crt /etc/rout/mtls/post.key {
        client_auth { mode require_and_verify; trusted_ca_cert_file /etc/rout/mtls/edge-ca.pem }
    }
    reverse_proxy 127.0.0.1:8080
}
""",
    "connectors": """
:8443 {
    import security_headers
    tls /etc/rout/mtls/connectors.crt /etc/rout/mtls/connectors.key {
        client_auth { mode require_and_verify; trusted_ca_cert_file /etc/rout/mtls/core-ca.pem }
    }
    reverse_proxy 127.0.0.1:8080
}
""",
    "worm": """
:9000 {
    import security_headers
    tls /etc/rout/mtls/worm.crt /etc/rout/mtls/worm.key {
        client_auth { mode require_and_verify; trusted_ca_cert_file /etc/rout/mtls/writers-ca.pem }
    }
    reverse_proxy 127.0.0.1:9001
}
""",
}

def main():
    for role, (pub_tcp, pub_udp, upstream, egress) in ROLES.items():
        (ROOT / f"iac/templates/cloud-init/{role}.yaml.tftpl").write_text(
            CLOUD_INIT.format(role=role))
        (ROOT / f"iac/templates/nftables/{role}.nft").write_text(
            nft(role, pub_tcp, pub_udp, upstream, egress))
        (ROOT / f"iac/templates/caddy/Caddyfile.{role}.tftpl").write_text(
            CADDY_COMMON.format(role=role) + CADDY_SITES[role])
    print(f"generated templates for {len(ROLES)} roles")

if __name__ == "__main__":
    main()
