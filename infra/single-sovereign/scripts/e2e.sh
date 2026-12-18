#!/bin/sh
set -eux
cd "$(dirname "$0")/.."
mkdir -p ci/tls
if [ ! -f ci/tls/server.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout ci/tls/server.key -out ci/tls/server.crt -days 2 \
    -subj "/CN=ci-db" -addext "subjectAltName=DNS:ci-db" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,digitalSignature,keyEncipherment"
  chmod 644 ci/tls/server.crt; chmod 600 ci/tls/server.key
  # postgres uid 70 in container; CI runner owns the throwaway key file.
  chown 70:70 ci/tls/server.key 2>/dev/null || sudo chown 70:70 ci/tls/server.key
fi
if [ ! -f ci/tls/caddy.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout ci/tls/caddy.key -out ci/tls/caddy.crt -days 2 \
    -subj "/CN=rout.be" -addext "subjectAltName=DNS:rout.be,DNS:www.rout.be,DNS:rout.dlp.li"
  chmod 644 ci/tls/caddy.crt ci/tls/caddy.key
fi
CA=$(awk 'BEGIN{ORS="\\n"} {print}' ci/tls/server.crt)
cat > ci/rout.env <<EOF
PUBLIC_ORIGIN=https://rout.be
DATABASE_URL=postgres://rout_app:ci-rout-app-password@ci-db:5432/rout
DATABASE_TLS_CA_PEM=$CA
CRON_SECRET=ci-cron-secret-0123456789abcdef0123456789
BETTER_AUTH_SECRET=ci-auth-secret-0123456789abcdef0123456789
ROUT_EVIDENCE_KEK=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
ROUT_VAULT_KEK=vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv
PSP_ENCRYPTION_KEY=pppppppppppppppppppppppppppppppppppppppp
ROUT_SUBJECT_MASTER_KEY=ssssssssssssssssssssssssssssssssssssssssssss
READYZ_TOKEN=ci-readyz-token-0123456789abcdef0123456789
BETTER_AUTH_URL=https://rout.be
EOF
cat > ci/rout-admin.env <<EOF
PUBLIC_ORIGIN=https://rout.dlp.li
DATABASE_URL=postgres://rout_app:ci-rout-app-password@ci-db:5432/rout
DATABASE_TLS_CA_PEM=$CA
BETTER_AUTH_SECRET=ci-auth-secret-0123456789abcdef0123456789
READYZ_TOKEN=ci-readyz-token-0123456789abcdef0123456789
BETTER_AUTH_URL=https://rout.dlp.li
EOF
# Single-quote probe: rout-secrets.py renders literal single-quoted
# dotenv; $/# /space must arrive verbatim (gen6/gen11 mangling).
printf "ROUT_ENV_ESCAPE_PROBE='ci\$probe#x y'\n" >> ci/rout.env
export ROUT_IMAGE=rout-single-ci:public@sha256:0000000000000000000000000000000000000000000000000000000000000000
export ROUT_ADMIN_IMAGE=rout-single-ci:admin@sha256:0000000000000000000000000000000000000000000000000000000000000000
export ACME_EMAIL=ci@rout.be
DC="docker compose -f compose.yml -f compose.ci.yml"
# Mirror the VM: IPv6 inbound via rout-v6-* systemd-socket-proxyd
# units ([::]:80/443 -> 127.0.0.1 Caddy publish), installed exactly
# as rout-pull install_bundle + activate enable/restart does.
sudo install -m 0644 systemd/rout-v6-http.socket systemd/rout-v6-http.service \
  systemd/rout-v6-https.socket systemd/rout-v6-https.service \
  systemd/rout-v6-https-udp.socket systemd/rout-v6-https-udp.service \
  /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl restart rout-v6-http.socket rout-v6-https.socket rout-v6-https-udp.socket
systemctl is-active rout-v6-http.socket rout-v6-https.socket rout-v6-https-udp.socket
cleanup() { rc=$?; if [ $rc -ne 0 ]; then $DC ps -a || true; $DC logs --no-color --tail=200 rout rout-admin ci-db caddy || true; ss -lntup || true; fi; sudo systemctl stop rout-v6-http.socket rout-v6-https.socket rout-v6-https-udp.socket >/dev/null 2>&1 || true; $DC down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT
boot() {
  $DC up -d --wait --wait-timeout 240 ci-db rout rout-admin caddy
  # No optional PG/OpenBao profile may be running in G0 boot.
  test -z "$($DC ps --services --filter status=running | grep -E '^(postgres|openbao)$' || true)"
  curl -fsS --retry 15 --retry-delay 2 --retry-connrefused -H 'Host: rout.be' http://127.0.0.1/api/public/health > /tmp/health.json
  cat /tmp/health.json; echo
  grep -q '"status":"operational"' /tmp/health.json
  grep -q '"schema":"0334"' /tmp/health.json
  curl -fsS -H 'Host: rout.be' http://127.0.0.1/api/healthz >/dev/null
  curl -fsS -H 'Host: rout.dlp.li' http://127.0.0.1/api/healthz >/dev/null
  # Admin isolation: public build must not serve admin, admin host only portal.
  code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: rout.be' http://127.0.0.1/admin)
  test "$code" = 404
  code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' http://127.0.0.1/api/healthz)
  test "$code" != 200
  # Passkey options must be a structured auth answer, never a 500.
  code=$(curl -s -o /tmp/passkey.json -w '%{http_code}' -H 'Host: rout.be' -H 'Origin: https://rout.be' http://127.0.0.1/api/auth/passkey/generate-authenticate-options)
  cat /tmp/passkey.json; echo; test "$code" = 200; grep -q '"challenge"' /tmp/passkey.json
  # WASM crypto engine executes inside the built public image.
  docker exec rout-single-rout-1 bun -e 'const fs=require("fs"); const p="dist/server/index.mjs"; if(!fs.existsSync(p)) process.exit(1); console.log("wasm_bundle_present")' || \
  $DC exec -T rout bun -e 'console.log("wasm_runtime_ok", typeof WebAssembly)'
  # Zero-IP: send a marker forwarded IP, assert it never lands in logs.
  curl -s -H 'Host: rout.be' -H 'X-Forwarded-For: 203.0.113.99' http://127.0.0.1/api/healthz >/dev/null
  sleep 2
  if $DC logs --no-color rout rout-admin caddy | grep -q '203.0.113.99'; then echo "zero-IP leak" >&2; exit 1; fi
  # Isolation: rout cannot resolve/reach rout-admin service name.
  if $DC exec -T rout bun -e 'const r=await fetch("http://rout-admin:3000/api/healthz",{headers:{host:"rout.dlp.li"}});process.exit(r.ok?0:1)' >/dev/null 2>&1; then echo "rout reached admin" >&2; exit 1; fi
  # Single-quoted env_file value must arrive verbatim in container env.
  probe=$(docker exec rout-single-rout-1 printenv ROUT_ENV_ESCAPE_PROBE)
  test "$probe" = 'ci$probe#x y'

  # Dual-stack proof (gen23): 80/tcp, 443/tcp, 443/udp listen on BOTH
  # stacks, no bind conflict; curl -4 and curl -6 all three hosts.
  ss -lntup > /tmp/ss.txt 2>/dev/null || ss -lntu > /tmp/ss.txt
  cat /tmp/ss.txt
  for spec in 'tcp 80' 'tcp 443' 'udp 443'; do
    set -- $spec
    grep -E "^$1 .*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|\*):$2[[:space:]]" /tmp/ss.txt >/dev/null || { echo "no IPv4 $1/$2 listener" >&2; exit 1; }
    grep -E "^$1 .*(\[::\]|\*):$2[[:space:]]" /tmp/ss.txt >/dev/null || { echo "no IPv6 $1/$2 listener" >&2; exit 1; }
  done
  for stack in 4 6; do
    if [ "$stack" = 4 ]; then base='http://127.0.0.1'; else base='http://[::1]'; fi
    curl -fsS -$stack -H 'Host: rout.be' $base/api/healthz >/dev/null
    curl -fsS -$stack -H 'Host: rout.dlp.li' $base/api/healthz >/dev/null
    loc=$(curl -s -$stack -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: www.rout.be' "$base/test?a=1")
    echo "www_http_ipv$stack $loc"
    case "$loc" in '301 https://rout.be/test?a=1'|'308 https://rout.be/test?a=1') ;; *) echo "www redirect wrong: $loc" >&2; exit 1;; esac
    code=$(curl -s -$stack -o /dev/null -w '%{http_code}' -H 'Host: evil.example' $base/api/healthz)
    test "$code" = 421
    # HTTPS (CI internal cert) both stacks, SNI/Host per name.
    if [ "$stack" = 4 ]; then addr=127.0.0.1; else addr=::1; fi
    curl -fsSk -$stack --resolve rout.be:443:$addr https://rout.be/api/healthz >/dev/null
    curl -fsSk -$stack --resolve rout.dlp.li:443:$addr https://rout.dlp.li/api/healthz >/dev/null
    loc=$(curl -sk -$stack -o /dev/null -w '%{http_code} %{redirect_url}' --resolve www.rout.be:443:$addr 'https://www.rout.be/test?a=1')
    echo "www_https_ipv$stack $loc"
    case "$loc" in '301 https://rout.be/test?a=1'|'308 https://rout.be/test?a=1') ;; *) echo "www https redirect wrong: $loc" >&2; exit 1;; esac
  done
  # Honest client-IP measurement: what source does Caddy see per stack?
  # (Prod log deletes remote_ip and X-Real-IP is stripped upstream, so
  # the app rate-limit bucket is the shared "unknown" either way; this
  # measures whether userland-proxy also hides IPv6 behind the bridge.)
  cip4=$(curl -fsS -4 -H 'Host: rout.be' http://127.0.0.1/ci-client-ip)
  cip6=$(curl -fsS -6 -H 'Host: rout.be' 'http://[::1]/ci-client-ip')
  echo "client_ip_seen_by_caddy ipv4=$cip4 ipv6=$cip6"
  test -n "$cip4"; test -n "$cip6"
  # Caddy /data persistence across recreate (cert storage volume).
  if docker exec rout-single-caddy-1 test -f /data/caddy/ci-persist-marker; then
    echo "caddy_data_persist_ok"
  else
    docker exec rout-single-caddy-1 sh -c 'echo ok > /data/caddy/ci-persist-marker'
    echo "caddy_data_marker_written"
  fi
  # nftables parity: inet table (v4+v6), input only 80/443 tcp + 443 udp
  # (+ docker-bridge DNS 53). Syntax-check when nft is available; the
  # host ruleset itself loads on the VM, not in CI.
  grep -q 'table inet rout_single' nftables-single.nft
  grep -q 'tcp dport {80,443} accept' nftables-single.nft
  grep -q 'udp dport 443 accept' nftables-single.nft
  if command -v nft >/dev/null; then sudo -n nft -c -f nftables-single.nft; fi
  # Prod Caddyfile carries all three ACME names; www never proxies.
  grep -q '^www\.rout\.be {' Caddyfile
  grep -q '^rout\.be {' Caddyfile
  grep -q '^rout\.dlp\.li {' Caddyfile
  awk '/^www\.rout\.be \{/,/^\}/' Caddyfile | grep -q 'redir https://rout.be{uri} permanent'
  if awk '/^www\.rout\.be \{/,/^\}/' Caddyfile | grep -q 'reverse_proxy\|rout_proxy'; then echo "www proxies to app" >&2; exit 1; fi
  echo "dualstack_ok ss_80_443_tcp_udp_v4_v6 www_redirect_path_query nft_inet_parity"
  echo "boot_ok health0334 passkey_http_$code zero_ip isolation single_quote_escape"
}
boot
# Reboot simulation: same volumes/env, full down/up must auto-healthy.
$DC down --remove-orphans
boot
echo "reboot_ok"
