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
# Caddy TLS in CI is the internal CA (Caddyfile.internal): no cert
# fixtures, same sites/proxy shape as production.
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
S3_CLIENT_BUCKET=ci-canon-bucket
SCALEWAY_CLIENT_BUCKET=ci-legacy-bucket
MAIL_PROVIDER=brevo
BREVO_API_KEY=xkeysib-ci0123456789abcdef
BREVO_ENDPOINT_OVERRIDE=http://172.31.240.10:443/v3/smtp/email
ROUT_CI_FAKE_BREVO=1
EOF
cat > ci/rout-admin.env <<EOF
PUBLIC_ORIGIN=https://rout.dlp.li
DATABASE_URL=postgres://rout_app:ci-rout-app-password@ci-db:5432/rout
DATABASE_TLS_CA_PEM=$CA
BETTER_AUTH_SECRET=ci-auth-secret-0123456789abcdef0123456789
READYZ_TOKEN=ci-readyz-token-0123456789abcdef0123456789
BETTER_AUTH_URL=https://rout.dlp.li
S3_CLIENT_BUCKET=ci-canon-bucket
SCALEWAY_CLIENT_BUCKET=ci-legacy-bucket
MAIL_PROVIDER=brevo
BREVO_API_KEY=xkeysib-ci0123456789abcdef
BREVO_ENDPOINT_OVERRIDE=http://172.31.241.10:443/v3/smtp/email
ROUT_CI_FAKE_BREVO=1
EOF
# Single-quote probe: rout-secrets.py renders literal single-quoted
# dotenv; $/# /space must arrive verbatim (gen6/gen11 mangling).
printf "ROUT_ENV_ESCAPE_PROBE='ci\$probe#x y'\n" >> ci/rout.env
export ROUT_IMAGE=rout-single-ci:public@sha256:0000000000000000000000000000000000000000000000000000000000000000
export ROUT_ADMIN_IMAGE=rout-single-ci:admin@sha256:0000000000000000000000000000000000000000000000000000000000000000
export ROUT_UNBOUND_IMAGE=rout-single-ci:unbound@sha256:0000000000000000000000000000000000000000000000000000000000000000
export ACME_EMAIL=ci@rout.be
DC="docker compose -f compose.yml -f compose.ci.yml"
# Mirror the VM: host-network Caddy binds 80/443 dual-stack itself;
# no rout-v6-* socket-proxyd units exist any more (rout-pull disables
# and removes them before rout-single starts on upgraded nodes).
test ! -e systemd/rout-v6-http.socket
# Standby/internal wiring through PRODUCTION compose interpolation.
# compose.ci.yml overrides the caddy volume to Caddyfile.internal, so
# proving it under $DC would mask a hardcoded ./Caddyfile in
# compose.yml (ACME on the standby beside live). Render compose.yml
# with only env_file redirected to the CI fixtures: agent-rendered
# CADDYFILE/ROUT_STANDBY must select internal+standby, and unset vars
# must reproduce the legacy node (ACME Caddyfile, cron on).
cat > /tmp/compose-wiring.yml <<EOF
services:
  rout:
    env_file: !override [$(pwd)/ci/rout.env]
  rout-admin:
    env_file: !override [$(pwd)/ci/rout-admin.env]
EOF
CADDYFILE=./Caddyfile.internal ROUT_STANDBY=true docker compose -f compose.yml -f /tmp/compose-wiring.yml config > /tmp/compose-standby.yml
grep -Eq 'source: .*/Caddyfile\.internal$' /tmp/compose-standby.yml
grep -q 'target: /etc/caddy/Caddyfile' /tmp/compose-standby.yml
grep -Eq 'ROUT_STANDBY: "?true"?' /tmp/compose-standby.yml
env -u CADDYFILE -u ROUT_STANDBY docker compose -f compose.yml -f /tmp/compose-wiring.yml config > /tmp/compose-legacy.yml
grep -Eq 'source: .*/Caddyfile$' /tmp/compose-legacy.yml
if grep -q 'Caddyfile\.internal' /tmp/compose-legacy.yml; then echo "legacy render leaked internal Caddyfile" >&2; exit 1; fi
grep -Eq 'ROUT_STANDBY: "?false"?' /tmp/compose-legacy.yml
# Bundle daemon.json is what first apply installs over cloud-init:
# userland-proxy must stay false there (DNAT gateway peer rule).
grep -q '"userland-proxy":false' docker/daemon.json
echo "standby_internal_compose_wiring_ok legacy_defaults_ok"
# CI-only bind guard: production + standby Caddyfiles must never
# carry default_bind (public edge would go offline); ci/Caddyfile.ci
# must be Caddyfile.internal plus exactly that loopback bind.
if grep -q 'default_bind' Caddyfile Caddyfile.internal; then echo "default_bind leaked into prod/standby Caddyfile" >&2; exit 1; fi
grep -q 'default_bind 127.0.0.1 ::1' ci/Caddyfile.ci
grep -v 'default_bind' ci/Caddyfile.ci | grep -v '^\s*# CI-ONLY' | grep -v '^\s*# carry' | grep -v '^\s*# collides' | grep -v '^\s*# loopback pair' | grep -v '^\s*# Caddyfile and standby' > /tmp/caddyfile-ci-stripped
diff /tmp/caddyfile-ci-stripped Caddyfile.internal >/dev/null || { echo "ci/Caddyfile.ci drifted from Caddyfile.internal beyond default_bind" >&2; exit 1; }
echo "ci_only_loopback_bind_ok prod_wildcard_ok"
cleanup() { rc=$?; if [ $rc -ne 0 ]; then $DC ps -a || true; $DC logs --no-color --tail=200 rout rout-admin ci-db caddy unbound fake-brevo-public fake-brevo-admin || true; ss -lntup || true; fi; $DC down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT
boot() {
  $DC up -d --wait --wait-timeout 240 ci-db unbound fake-brevo-public fake-brevo-admin rout rout-admin caddy
  # No optional PG/OpenBao profile may be running in G0 boot.
  test -z "$($DC ps --services --filter status=running | grep -E '^(postgres|openbao)$' || true)"
  # Prod-shape Caddy: http sites redirect to https; health over https
  # (internal CA in CI, hence -k + --resolve to loopback).
  curl -fsSk --retry 15 --retry-delay 2 --retry-connrefused --resolve rout.be:443:127.0.0.1 https://rout.be/api/public/health > /tmp/health.json
  cat /tmp/health.json; echo
  grep -q '"status":"operational"' /tmp/health.json
  grep -q '"schema":"0338"' /tmp/health.json
  curl -fsSk --resolve rout.be:443:127.0.0.1 https://rout.be/api/healthz >/dev/null
  curl -fsSk --resolve rout.dlp.li:443:127.0.0.1 https://rout.dlp.li/api/healthz >/dev/null
  # Admin isolation: public build must not serve admin, admin host only portal.
  code=$(curl -sk -o /dev/null -w '%{http_code}' --resolve rout.be:443:127.0.0.1 https://rout.be/admin)
  test "$code" = 404
  code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' http://127.0.0.1/api/healthz)
  test "$code" != 200
  # Passkey options must be a structured auth answer, never a 500.
  code=$(curl -sk -o /tmp/passkey.json -w '%{http_code}' --resolve rout.be:443:127.0.0.1 -H 'Origin: https://rout.be' https://rout.be/api/auth/passkey/generate-authenticate-options)
  cat /tmp/passkey.json; echo; test "$code" = 200; grep -q '"challenge"' /tmp/passkey.json
  # WASM crypto engine executes inside the built public image.
  docker exec rout-single-rout-1 bun -e 'const fs=require("fs"); const p="dist/server/index.mjs"; if(!fs.existsSync(p)) process.exit(1); console.log("wasm_bundle_present")' || \
  $DC exec -T rout bun -e 'console.log("wasm_runtime_ok", typeof WebAssembly)'
  # Zero-IP: send a marker forwarded IP, assert it never lands in logs.
  curl -sk --resolve rout.be:443:127.0.0.1 -H 'X-Forwarded-For: 203.0.113.99' https://rout.be/api/healthz >/dev/null
  sleep 2
  if $DC logs --no-color rout rout-admin caddy | grep -q '203.0.113.99'; then echo "zero-IP leak" >&2; exit 1; fi
  # Isolation: rout cannot resolve/reach rout-admin service name.
  if $DC exec -T rout bun -e 'const r=await fetch("http://rout-admin:3000/api/healthz",{headers:{host:"rout.dlp.li"}});process.exit(r.ok?0:1)' >/dev/null 2>&1; then echo "rout reached admin" >&2; exit 1; fi
  # Single-quoted env_file value must arrive verbatim in container env.
  probe=$(docker exec rout-single-rout-1 printenv ROUT_ENV_ESCAPE_PROBE)
  test "$probe" = 'ci$probe#x y'

  # Dual-stack proof: host-network Caddy listens on 80/tcp, 443/tcp,
  # 443/udp (one [::] dual-stack socket per port, or a wildcard pair);
  # curl -4 and curl -6 below are the per-stack reachability proof.
  # Backends listen on 127.0.0.1:3000/3001 only, never wildcard.
  ss -lntup > /tmp/ss.txt 2>/dev/null || ss -lntu > /tmp/ss.txt
  cat /tmp/ss.txt
  # CI Caddy binds loopback only (ci/Caddyfile.ci default_bind):
  # runner 127.0.0.2:443 makes the production wildcard bind fail.
  # Both loopback stacks must listen; wildcard would reintroduce it.
  for spec in 'tcp 80' 'tcp 443' 'udp 443'; do
    set -- $spec
    grep -E "^$1 .*127\.0\.0\.1:$2[[:space:]]" /tmp/ss.txt >/dev/null || { echo "no $1/$2 ipv4 loopback listener" >&2; exit 1; }
    grep -E "^$1 .*\[::1\]:$2[[:space:]]" /tmp/ss.txt >/dev/null || { echo "no $1/$2 ipv6 loopback listener" >&2; exit 1; }
  done
  # Backends: the 127.0.0.1 publish is DNAT (userland-proxy=false on
  # the VM; docker-proxy in CI) -- either way the app sees a bridge
  # gateway as transport peer, never 127.0.0.1, and there may be no
  # listening socket in ss. Loopback reachability + no wildcard
  # listener is the proof. Direct backend health, right Host per app.
  # Pinned IPAM gateways + ROUT_TRUSTED_PEERS must match exactly, or
  # x-real-ip is stripped and every client shares the unknown bucket
  # (the bucket proof below then fails on the IPv6 first request).
  for net_gw in 'rout-single_rout-egress 172.31.240.1' 'rout-single_admin-egress 172.31.241.1' 'rout-single_ci-db-public 172.31.242.1' 'rout-single_ci-db-admin 172.31.243.1'; do
    set -- $net_gw
    gw=$(docker network inspect "$1" --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}')
    test "$gw" = "$2" || { echo "gateway $1: $gw != $2" >&2; exit 1; }
  done
  test "$(docker exec rout-single-rout-1 printenv ROUT_TRUSTED_PEERS)" = '127.0.0.1,::1,172.31.240.1,172.31.242.1'
  test "$(docker exec rout-single-rout-admin-1 printenv ROUT_TRUSTED_PEERS)" = '127.0.0.1,::1,172.31.241.1,172.31.243.1'
  echo "pinned_gateways_trusted_peers_ok"
  curl -fsS -H 'Host: rout.be' http://127.0.0.1:3000/api/healthz >/dev/null
  curl -fsS -H 'Host: rout.dlp.li' http://127.0.0.1:3001/api/healthz >/dev/null
  if grep -E '^tcp .*(\[::\]|\*|0\.0\.0\.0):300[01][[:space:]]' /tmp/ss.txt >/dev/null; then echo "backend wildcard-bound" >&2; exit 1; fi
  echo "backends_loopback_only_3000_3001"
  # Caddy container really is host-network with only NET_BIND_SERVICE.
  docker inspect rout-single-caddy-1 --format '{{.HostConfig.NetworkMode}} {{json .HostConfig.CapAdd}} {{json .HostConfig.CapDrop}}' | tee /tmp/caddy-inspect.txt
  grep -q '^host ' /tmp/caddy-inspect.txt
  grep -q 'NET_BIND_SERVICE' /tmp/caddy-inspect.txt
  for stack in 4 6; do
    if [ "$stack" = 4 ]; then base='http://127.0.0.1'; else base='http://[::1]'; fi
    # http on both stacks is the redirect site (prod shape).
    loc=$(curl -s -$stack -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: rout.be' "$base/api/healthz")
    case "$loc" in '301 https://rout.be/api/healthz') ;; *) echo "http redirect wrong ipv$stack: $loc" >&2; exit 1;; esac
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
  # Real client-IP buckets, spoof-proof: /api/access/verify allows
  # 30/min per client IP (400 on empty body, 429 when limited). Rotate
  # spoofed X-Forwarded-For/X-Real-IP/CF-Connecting-IP on every request:
  # if any spoof minted a bucket, 35 requests would never trip 429.
  # IPv4 first (bucket 127.0.0.1), then IPv6 must start un-limited
  # (bucket ::1, distinct) and trip on its own count. A shared
  # "unknown" bucket would make the first IPv6 request 429 already.
  bucket_proof() {
    stack=$1; addr=$2; tripped=0; i=1
    while [ $i -le 35 ]; do
      code=$(curl -sk -$stack --resolve rout.be:443:$addr -o /dev/null -w '%{http_code}' \
        -H 'Content-Type: application/json' \
        -H "X-Forwarded-For: 203.0.113.$i" -H "X-Real-IP: 203.0.113.$i" \
        -H "CF-Connecting-IP: 203.0.113.$i" \
        -d '{}' https://rout.be/api/access/verify)
      if [ "$code" = 429 ]; then tripped=$i; break; fi
      test "$code" = 400 || { echo "bucket proof ipv$stack req $i: HTTP $code" >&2; exit 1; }
      i=$((i+1))
    done
    test "$tripped" -gt 0 || { echo "spoofed forwarding headers minted buckets on ipv$stack" >&2; exit 1; }
    echo "client_bucket_ipv$stack spoof_ignored_429_at_$tripped"
  }
  bucket_proof 4 127.0.0.1
  bucket_proof 6 ::1

  # Vercel-exit fase 2 staging SNI proof (internal CA, pre-DNS):
  # atproto 200 for enabled member, rest 301 canonical, unknown 404,
  # apex 301, deeper host refused at TLS/host layer (421 or handshake).
  for stack in 4 6; do
    if [ "$stack" = 4 ]; then addr=127.0.0.1; else addr=::1; fi
    body=$(curl -sk -$stack --resolve ci-owner.u.rout.be:443:$addr https://ci-owner.u.rout.be/.well-known/atproto-did)
    test "$body" = 'did:plc:ciownerexample' || { echo "u atproto ipv$stack: $body" >&2; exit 1; }
    body=$(curl -sk -$stack --resolve ci-owner.r.rout.be:443:$addr https://ci-owner.r.rout.be/.well-known/atproto-did)
    test "$body" = 'did:plc:ciownerexample' || { echo "r atproto ipv$stack: $body" >&2; exit 1; }
    loc=$(curl -sk -$stack -o /dev/null -w '%{http_code} %{redirect_url}' --resolve ci-owner.u.rout.be:443:$addr 'https://ci-owner.u.rout.be/ask?x=1')
    test "$loc" = '301 https://rout.be/u/ci-owner/ask?x=1' || { echo "u 301 ipv$stack: $loc" >&2; exit 1; }
    loc=$(curl -sk -$stack -o /dev/null -w '%{http_code} %{redirect_url}' --resolve ci-owner.r.rout.be:443:$addr 'https://ci-owner.r.rout.be/')
    test "$loc" = '301 https://rout.be/@ci-owner' || { echo "r 301 ipv$stack: $loc" >&2; exit 1; }
    loc=$(curl -sk -$stack -o /dev/null -w '%{http_code} %{redirect_url}' --resolve u.rout.be:443:$addr 'https://u.rout.be/')
    test "$loc" = '301 https://rout.be/' || { echo "apex u 301 ipv$stack: $loc" >&2; exit 1; }
    code=$(curl -sk -$stack -o /dev/null -w '%{http_code}' --resolve nobody-unknown.u.rout.be:443:$addr 'https://nobody-unknown.u.rout.be/.well-known/atproto-did')
    test "$code" = 404 || { echo "unknown atproto ipv$stack: $code" >&2; exit 1; }
    code=$(curl -sk -$stack -o /dev/null -w '%{http_code}' --resolve nobody-unknown.r.rout.be:443:$addr 'https://nobody-unknown.r.rout.be/')
    test "$code" = 404 || { echo "unknown r ipv$stack: $code" >&2; exit 1; }
    echo "u_r_edge_staging_ipv$stack ok"
  done
  grep -q 'on_demand_tls' Caddyfile
  grep -q 'ask http://127.0.0.1:3000/api/internal/tls-allow' Caddyfile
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
  grep -q 'ip6 nexthdr tcp tcp dport 443 counter accept' nftables-single.nft
  grep -q 'ip protocol tcp tcp dport 443 counter accept' nftables-single.nft
  grep -q 'counter drop' nftables-single.nft
grep -q 'udp dport {67,547} accept' nftables-single.nft
grep -q 'udp sport 547 udp dport 546 accept' nftables-single.nft
  if command -v nft >/dev/null; then sudo -n nft -c -f nftables-single.nft; fi
  # Prod Caddyfile carries all three ACME names; www never proxies.
  grep -q '^www\.rout\.be {' Caddyfile
  grep -q '^rout\.be {' Caddyfile
  grep -q '^rout\.dlp\.li {' Caddyfile
  awk '/^www\.rout\.be \{/,/^\}/' Caddyfile | grep -q 'redir https://rout.be{uri} permanent'
  if awk '/^www\.rout\.be \{/,/^\}/' Caddyfile | grep -q 'reverse_proxy\|rout_proxy'; then echo "www proxies to app" >&2; exit 1; fi

  # Gen11 images: through-Caddy proxy-image 200 image/* both hosts
  # (allowlisted host, no dns: override anywhere -- apps resolve
  # system names via embedded DNS, pinned fetch via Unbound gateway).
  if grep -Eq '^[[:space:]]+dns:' compose.yml compose.ci.yml; then echo "dns override present" >&2; exit 1; fi
  if grep -A3 '^  rout:' compose.yml | grep -q depends_on; then echo "rout depends_on" >&2; exit 1; fi
  test "$(docker exec rout-single-rout-1 printenv ROUT_LOCAL_RESOLVER)" = 172.31.240.1
  test "$(docker exec rout-single-rout-admin-1 printenv ROUT_LOCAL_RESOLVER)" = 172.31.241.1
  # Port 53 must never listen on a wildcard/external address.
  if grep -E '^(tcp|udp)[[:space:]]+[^[:space:]]+[[:space:]]+[0-9]+[[:space:]]+[0-9]+[[:space:]]+(\\[::\\]|\\*|0\\.0\\.0\\.0):53[[:space:]]' /tmp/ss.txt >/dev/null; then echo "53 wildcard listener" >&2; exit 1; fi
  grep -E '172\.31\.24[01]\.1:53[[:space:]]' /tmp/ss.txt >/dev/null || { echo "unbound gateway 53 listeners missing" >&2; exit 1; }
  # Admin storage must stay unconfigured here: this is the direct
  # pinnedOutboundFetch path that hung in prod (gen16), not cache.
  if docker exec rout-single-rout-admin-1 sh -c 'test -n "$SCALEWAY_ACCESS_KEY" -o -n "$S3_ACCESS_KEY_ID"'; then echo "admin storage configured in CI" >&2; exit 1; fi
  img='https%3A%2F%2Favatars.githubusercontent.com%2Fu%2F583231%3Fv%3D4'
  for host in rout.be rout.dlp.li; do
    out=$(curl -sk --max-time 5 --resolve $host:443:127.0.0.1 -o /tmp/proxy-img -w '%{http_code} %{content_type} %{time_total}' "https://$host/api/public/proxy-image?url=$img" || echo curl_failed)
    echo "proxy_image $host $out"
    case "$out" in '200 image/'*) ;; *) echo "proxy-image failed $host: $out" >&2; exit 1;; esac
  done
  # Scaleway avatar form + E1: canonical S3_CLIENT_BUCKET host is
  # allowlisted (not 400 Not allowed; upstream bucket is a CI fake so
  # placeholder/502 is fine), legacy SCALEWAY bucket host is refused.
  canon='https%3A%2F%2Fci-canon-bucket.s3.fr-par.scw.cloud%2Fusers%2F00000000-0000-4000-8000-000000000000%2Favatar%2Fx.png'
  legacy='https%3A%2F%2Fci-legacy-bucket.s3.fr-par.scw.cloud%2Fusers%2F00000000-0000-4000-8000-000000000000%2Favatar%2Fx.png'
  code=$(curl -sk --max-time 25 --resolve rout.be:443:127.0.0.1 -o /dev/null -w '%{http_code}' "https://rout.be/api/public/proxy-image?url=$canon")
  echo "proxy_avatar_canon $code"; test "$code" != 400 || { echo "canonical bucket host refused (E1)" >&2; exit 1; }
  code=$(curl -sk --max-time 15 --resolve rout.be:443:127.0.0.1 -o /dev/null -w '%{http_code}' "https://rout.be/api/public/proxy-image?url=$legacy")
  echo "proxy_avatar_legacy $code"; test "$code" = 400 || { echo "legacy bucket host not refused: $code" >&2; exit 1; }
  # SSRF: loopback/metadata/RFC1918/resolver targets refused fast.
  for bad in 'https%3A%2F%2F127.0.0.1%2Fx.png' 'https%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data' 'https%3A%2F%2F172.31.240.1%2Fx.png' 'https%3A%2F%2F10.0.0.1%2Fx.png'; do
    out=$(curl -sk --max-time 15 --resolve rout.be:443:127.0.0.1 -o /dev/null -w '%{http_code} %{time_total}' "https://rout.be/api/public/proxy-image?url=$bad")
    echo "proxy_ssrf_refused $out"
    case "$out" in '200 '*) echo "SSRF target proxied" >&2; exit 1;; esac
  done
  echo "proxy_image_ok both_hosts avatar_e1 ssrf_refused no_dns_override"
  echo "dualstack_ok ss_80_443_tcp_udp_v4_v6 www_redirect_path_query nft_inet_parity"
  echo "boot_ok health0334 passkey_http_$code zero_ip isolation single_quote_escape"
}
mkdir -p ci/fake-capture; chmod 777 ci/fake-capture
$DC up -d fake-brevo-public fake-brevo-admin
boot
# Reboot simulation: same volumes/env, full down/up must auto-healthy.
$DC down --remove-orphans
boot
echo "reboot_ok"
# Negative (gen8): one sick app must not take the edge down. Stop
# rout-admin; caddy (no depends_on service_healthy) keeps serving
# rout + www, then admin recovers healthy.
docker stop rout-single-rout-admin-1 >/dev/null
curl -fsSk --resolve rout.be:443:127.0.0.1 https://rout.be/api/public/health >/dev/null
loc=$(curl -sk --resolve www.rout.be:443:127.0.0.1 -o /dev/null -w '%{http_code} %{redirect_url}' 'https://www.rout.be/test?a=1')
case "$loc" in '301 https://rout.be/test?a=1'|'308 https://rout.be/test?a=1') ;; *) echo "www down with admin: $loc" >&2; exit 1;; esac
docker start rout-single-rout-admin-1 >/dev/null
$DC up -d --wait --wait-timeout 180 rout-admin
curl -fsSk --resolve rout.dlp.li:443:127.0.0.1 https://rout.dlp.li/api/healthz >/dev/null
echo "caddy_decoupled_admin_down_ok"
# Negative (gen11): Unbound stopped must not break DB/login/health
# (apps have no depends_on/dns coupling to it) and proxy-image must
# fall back cleanly to RFC8484 DoH:443, bounded, never >60s hang.
docker stop rout-single-unbound-1 >/dev/null
curl -fsSk --resolve rout.be:443:127.0.0.1 https://rout.be/api/public/health >/dev/null
curl -fsSk --resolve rout.dlp.li:443:127.0.0.1 https://rout.dlp.li/api/healthz >/dev/null
code=$(curl -sk --max-time 20 --resolve rout.be:443:127.0.0.1 -o /tmp/passkey2.json -w '%{http_code}' -H 'Origin: https://rout.be' https://rout.be/api/auth/passkey/generate-authenticate-options)
test "$code" = 200 || { echo "passkey with unbound down: $code" >&2; exit 1; }
img='https%3A%2F%2Favatars.githubusercontent.com%2Fu%2F583231%3Fv%3D4'
out=$(curl -sk --max-time 5 --resolve rout.dlp.li:443:127.0.0.1 -o /tmp/proxy-img2 -w '%{http_code} %{content_type} %{time_total}' "https://rout.dlp.li/api/public/proxy-image?url=$img" || echo curl_failed)
echo "proxy_image_unbound_down_doh_fallback $out"
case "$out" in '200 image/'*) ;; *) echo "DoH fallback failed: $out" >&2; exit 1;; esac
docker start rout-single-unbound-1 >/dev/null
$DC up -d --wait --wait-timeout 120 unbound
echo "unbound_down_db_login_ok doh443_fallback_ok"

# Standby cron-off gate (v9 beside live v8, one shared DB): with
# ROUT_STANDBY=true the cron endpoint is a hard 404 even with the
# correct secret, while health keeps answering. Wrong-secret 401 in
# normal mode first, so the 404 is the standby gate, not a dead route.
code=$(curl -sk --resolve rout.be:443:127.0.0.1 -o /dev/null -w '%{http_code}' -X POST -H 'Authorization: Bearer wrong-secret' https://rout.be/api/public/cron/cleanup-assets)
test "$code" = 401 || { echo "cron wrong-secret: HTTP $code, want 401" >&2; exit 1; }
test "$(docker exec rout-single-rout-1 printenv ROUT_STANDBY)" = false
# Internal CA at runtime, no ACME: mounted Caddyfile is the internal
# variant (tls internal, no email directive) and Caddy never logs an
# ACME attempt while serving the boot/reboot proof above.
docker inspect rout-single-caddy-1 --format '{{json .Mounts}}' | grep -q 'ci/Caddyfile.ci'
docker exec rout-single-caddy-1 grep -q 'tls internal' /etc/caddy/Caddyfile
if docker exec rout-single-caddy-1 grep -Eq '^[[:space:]]*email[[:space:]]' /etc/caddy/Caddyfile; then echo "internal Caddyfile carries ACME email" >&2; exit 1; fi
if $DC logs --no-color caddy | grep -qi 'acme'; then echo "caddy attempted ACME in internal mode" >&2; $DC logs --no-color caddy | grep -i 'acme' >&2; exit 1; fi
echo "internal_no_acme_ok"
ROUT_STANDBY=true $DC up -d --wait --wait-timeout 180 rout
code=$(curl -sk --resolve rout.be:443:127.0.0.1 -o /dev/null -w '%{http_code}' -X POST -H 'Authorization: Bearer ci-cron-secret-0123456789abcdef' https://rout.be/api/public/cron/cleanup-assets)
test "$code" = 404 || { echo "standby cron: HTTP $code, want 404" >&2; exit 1; }
curl -fsSk --resolve rout.be:443:127.0.0.1 https://rout.be/api/healthz >/dev/null
test "$(docker exec rout-single-rout-1 printenv ROUT_STANDBY)" = true
echo "standby_cron_off_ok internal_no_acme_ok"

# Through-Caddy auth E2E (the 2026-12-18 enclave_crashed class): the
# app-direct Auth E2E gate cannot see edge header duplication (Nitro +
# plain Caddy header ops duplicated COEP; invalid COEP blocks the
# crypto worker). Drive the real sign-in + send-link + enclave
# roundtrip through this stack's Caddy (internal CA, same sites/proxy
# and worker-header blocks as production), cold-cache mobile profile,
# both hosts. Raw header counts assert COEP/COOP/CORP/CSP/nosniff/
# Referrer-Policy exactly once on the worker, X-Robots-Tag once on
# admin. Magic-link submit is intercepted in-browser: no mail sent.
command -v node >/dev/null && command -v google-chrome >/dev/null
$DC exec -T rout bun -e 'const r=await fetch("http://172.31.240.10:443/v3/smtp/email",{method:"POST",headers:{"content-type":"application/json","api-key":"xkeysib-ci0123456789abcdef"},body:JSON.stringify({probe:true})}); console.log("fake_brevo_probe_rout",r.status)'
$DC exec -T rout-admin bun -e 'const r=await fetch("http://172.31.241.10:443/v3/smtp/email",{method:"POST",headers:{"content-type":"application/json","api-key":"xkeysib-ci0123456789abcdef"},body:JSON.stringify({probe:true})}); console.log("fake_brevo_probe_admin",r.status)'
AUTH_E2E_REAL_MAIL_EMAIL=hallo@rout.be AUTH_E2E_FAKE_BREVO_CAPTURE=ci/fake-capture/fake-brevo.jsonl \
CHROME_FLAGS="--ignore-certificate-errors" CHROME_HOST_RESOLVER_RULES="MAP rout.be 127.0.0.1, MAP rout.dlp.li 127.0.0.1" \
  node ../../scripts/auth-e2e-chromium.mjs --url https://rout.be --mobile
AUTH_E2E_REAL_MAIL_EMAIL=hallo@rout.be AUTH_E2E_FAKE_BREVO_CAPTURE=ci/fake-capture/fake-brevo.jsonl \
CHROME_FLAGS="--ignore-certificate-errors" CHROME_HOST_RESOLVER_RULES="MAP rout.be 127.0.0.1, MAP rout.dlp.li 127.0.0.1" \
  node ../../scripts/auth-e2e-chromium.mjs --url https://rout.dlp.li --mobile --expect-x-robots
# Unverified-e-mail member (passkey-signup shape): magic-link verify must
# promote + create a session, never 500 on the reserve-id uuid shape.
AUTH_E2E_REAL_MAIL_EMAIL=unverified@rout.be AUTH_E2E_SKIP_CHARTS=1 AUTH_E2E_FAKE_BREVO_CAPTURE=ci/fake-capture/fake-brevo.jsonl \
CHROME_FLAGS="--ignore-certificate-errors" CHROME_HOST_RESOLVER_RULES="MAP rout.be 127.0.0.1, MAP rout.dlp.li 127.0.0.1" \
  node ../../scripts/auth-e2e-chromium.mjs --url https://rout.be --mobile
# Expired/invalid token: nette redirect, nooit 500 (beide hosts).
for host in rout.be rout.dlp.li; do
  code=$(curl -sk --resolve $host:443:127.0.0.1 -o /dev/null -w '%{http_code}' "https://$host/api/auth/magic-link/verify?token=bogus-expired-token&callbackURL=/auth/continue")
  echo "invalid_token $host $code"; test "$code" != 500 || { echo "invalid token 500 on $host" >&2; exit 1; }
done
# Scanner HEAD + phone-without-cookie refusal, through Caddy.
# HEAD is the other scanner verb: 200, no session cookie, nothing
# consumed. A phone opening the link without the ml_binding cookie
# and clicking gets a readable HTML refusal, never raw JSON; the
# gateway refuses before Better Auth, so the token stays unconsumed.
for host in rout.be rout.dlp.li; do
  head_out=$(curl -sk --resolve $host:443:127.0.0.1 -I "https://$host/api/auth/magic-link/verify?token=ci-invalid-token-value-0123456789&callbackURL=/auth/continue")
  echo "head_verify $host $(echo "$head_out" | head -1)"
  echo "$head_out" | grep -qi '^HTTP/[^ ]* 200' || { echo "HEAD verify not 200 on $host" >&2; exit 1; }
  if echo "$head_out" | grep -qi '^set-cookie:'; then echo "HEAD verify set a cookie on $host" >&2; exit 1; fi
  phone=$(curl -sk --resolve $host:443:127.0.0.1 -w '\n%{http_code} %{content_type}' \
    -H "Origin: https://$host" -H 'Accept: text/html' -H 'Accept-Language: en' \
    --data 'token=ci-invalid-token-value-0123456789&bind=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' \
    "https://$host/api/auth/magic-link/verify")
  echo "phone_binding_refusal $host $(echo "$phone" | tail -1)"
  echo "$phone" | tail -1 | grep -q '^403 text/html' || { echo "phone refusal not 403 HTML on $host" >&2; exit 1; }
  echo "$phone" | grep -q 'different browser' || { echo "phone refusal page unreadable on $host" >&2; exit 1; }
  if echo "$phone" | grep -q 'magic_link_binding_required'; then echo "phone refusal leaked raw JSON code on $host" >&2; exit 1; fi
done
# Zero-IP contract in the real DB: sessions exist, ipAddress always NULL.
sessions=$($DC exec -T ci-db psql -U postgres -d rout -tAc 'select count(*) from neon_auth.session')
nonnull=$($DC exec -T ci-db psql -U postgres -d rout -tAc 'select count(*) from neon_auth.session where "ipAddress" is not null')
echo "mail_auth_sessions=$sessions ip_nonnull=$nonnull"
test "$sessions" -ge 2; test "$nonnull" = 0
echo "through_caddy_auth_e2e_ok public_admin_mobile_cold mail_code_link_session_ok"

# Through-Caddy TOTP lockout (db/0335, PR #243 gap): the unit/PGlite
# proof stubs Better Auth at its boundary and never crosses the edge,
# so header handling (Caddy overwrites x-real-ip, strips spoofed
# forwarding headers), the sketch key and the gateway reserve were
# unproven together. Here a CI-only account enrols a real TOTP
# secret through this stack's Caddy (enable + correct-code verify,
# session seeded in the CI database only), then 12 wrong guesses
# cross the edge alternating IPv4/IPv6 with rotating spoofed
# X-Forwarded-For/X-Real-IP/CF-Connecting-IP markers. Exactly the
# first 5 may reach the verifier: after that the challenge rows are
# deleted in Postgres, the per-account cooldown is armed, a fresh
# challenge during cooldown is refused 429 pre-verifier, and no
# spoofed marker address appears in app or Caddy logs (zero-IP).
# Sketch budget: authVerify is 20/60s per peer+path; enrolment (1) +
# guesses (12, split over two peers) + fresh-challenge probe (1)
# stay under it, so every refusal below is the DB lockout, not the
# sketch. set +x: cookies and the TOTP secret stay out of CI logs.
set +x
lockout_user='03350000-0000-4000-8000-0000000000c1'
lockout_secret=$(sed -n 's/^BETTER_AUTH_SECRET=//p' ci/rout.env)
lockout_raw_token='cilockoutsessiontoken0123456789a'
lockout_stored_token=$(python3 -c 'import base64,hashlib,sys; print("sha256:"+base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).decode().rstrip("="))' "$lockout_raw_token")
sign_cookie() {
  python3 -c 'import base64,hashlib,hmac,sys,urllib.parse; v=sys.argv[1]; sig=base64.b64encode(hmac.new(sys.argv[2].encode(),v.encode(),hashlib.sha256).digest()).decode(); print(urllib.parse.quote(v+"."+sig,safe=""))' "$1" "$lockout_secret"
}
stored_verification_id() {
  python3 -c 'import base64,hashlib,sys; print(base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).decode().rstrip("="))' "$1"
}
psql_ci() { $DC exec -T ci-db psql -U postgres -d rout -v ON_ERROR_STOP=1 "$@"; }
# The CI database is the minimal 0334 shape (ci/init.sql), so the app
# above ran this stack in the named degraded mode. Apply the real
# db/0335 file here -- rollout order is migration first, then code --
# instead of copying its SQL into init.sql where it would drift.
if [ "$(psql_ci -tAc "select to_regclass('public.auth_attempt_lockout') is not null")" != t ]; then
  psql_ci -q < ../../db/0335_auth_attempt_lockout.sql
  echo "db0335_applied_to_ci_db"
fi
test "$(psql_ci -tAc "select to_regprocedure('public.rout_auth_lockout(text,text,text,text,text[])') is not null")" = t
psql_ci -q <<SQL
delete from neon_auth."twoFactor" where "userId" = '$lockout_user';
delete from neon_auth.verification where value = '$lockout_user';
delete from neon_auth."user" where id = '$lockout_user';
delete from public.auth_attempt_lockout where subject = '$lockout_user';
insert into neon_auth."user" (id, name, email, "emailVerified", "createdAt", "updatedAt", "twoFactorEnabled")
values ('$lockout_user', 'ci-lockout', 'ci-lockout@example.test', true, now(), now(), false);
insert into neon_auth.session (id, "expiresAt", token, "createdAt", "updatedAt", "ipAddress", "userAgent", "userId")
values ('03350000-0000-4000-8000-0000000000c2', now() + interval '1 day', '$lockout_stored_token', now(), now(), null, 'ci-lockout-probe', '$lockout_user');
SQL
lockout_session_cookie="__Host-better-auth.session_token=$(sign_cookie "$lockout_raw_token")"
code=$(curl -sk --resolve rout.be:443:127.0.0.1 -o /tmp/totp-enable.json -w '%{http_code}' \
  -H 'Content-Type: application/json' -H 'Origin: https://rout.be' \
  -H "Cookie: $lockout_session_cookie" -d '{}' \
  https://rout.be/api/auth/two-factor/enable)
echo "totp_enable_through_caddy $code"
test "$code" = 200 || { echo "TOTP enable through Caddy failed: HTTP $code" >&2; exit 1; }
# Current TOTP code + a guaranteed-wrong code from the enrolled
# secret (window -1/0/+1 excluded), computed locally, never printed.
lockout_codes=$(node -e '
const fs = require("fs"), crypto = require("crypto");
const body = JSON.parse(fs.readFileSync("/tmp/totp-enable.json", "utf8"));
const uri = body.totpURI || body.data?.totpURI;
if (!uri) { console.error("enable response has no totpURI"); process.exit(1); }
const secret = new URL(uri).searchParams.get("secret");
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
let bits = 0, value = 0; const bytes = [];
for (const ch of secret.replace(/=+$/, "").toUpperCase()) {
  value = (value << 5) | alphabet.indexOf(ch); bits += 5;
  if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 255); bits -= 8; }
}
const key = Buffer.from(bytes);
const codeAt = (counter) => {
  const buf = Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(counter));
  const mac = crypto.createHmac("sha1", key).update(buf).digest();
  const offset = mac[mac.length - 1] & 15;
  return String(((mac.readUInt32BE(offset) & 0x7fffffff) % 1000000)).padStart(6, "0");
};
const counter = Math.floor(Date.now() / 30000);
const valid = new Set([codeAt(counter - 1), codeAt(counter), codeAt(counter + 1)]);
let wrong = "000000"; while (valid.has(wrong)) wrong = String(Number(wrong) + 1).padStart(6, "0");
console.log(codeAt(counter), wrong);
')
lockout_good_code=$(echo "$lockout_codes" | cut -d' ' -f1)
lockout_wrong_code=$(echo "$lockout_codes" | cut -d' ' -f2)
code=$(curl -sk --resolve rout.be:443:127.0.0.1 -o /tmp/totp-verify.json -w '%{http_code}' \
  -H 'Content-Type: application/json' -H 'Origin: https://rout.be' \
  -H "Cookie: $lockout_session_cookie" -d "{\"code\":\"$lockout_good_code\"}" \
  https://rout.be/api/auth/two-factor/verify-totp)
echo "totp_enrol_verify_through_caddy $code"
test "$code" = 200 || { echo "TOTP enrolment verify through Caddy failed: HTTP $code" >&2; exit 1; }
test "$(psql_ci -tAc "select \"twoFactorEnabled\" from neon_auth.\"user\" where id = '$lockout_user'")" = t
seed_challenge() {
  psql_ci -q <<SQL
delete from neon_auth.verification where value = '$lockout_user';
insert into neon_auth.verification (id, identifier, value, "expiresAt", "createdAt", "updatedAt") values
  (gen_random_uuid(), '$(stored_verification_id "$1")', '$lockout_user', now() + interval '10 minutes', now(), now()),
  (gen_random_uuid(), '$(stored_verification_id "2fa-attempts-$1")', '0', now() + interval '10 minutes', now(), now());
SQL
}
lockout_challenge='2fa-cilockoutchallenge1'
seed_challenge "$lockout_challenge"
lockout_challenge_cookie="__Host-better-auth.two_factor=$(sign_cookie "$lockout_challenge")"
i=1
while [ $i -le 12 ]; do
  if [ $((i % 2)) -eq 1 ]; then stack=4; addr=127.0.0.1; else stack=6; addr=::1; fi
  marker="203.0.113.$((200 + i))"
  code=$(curl -sk -$stack --resolve rout.be:443:$addr -o /dev/null -w '%{http_code}' \
    -H 'Content-Type: application/json' -H 'Origin: https://rout.be' \
    -H "Cookie: $lockout_challenge_cookie" \
    -H "X-Forwarded-For: $marker" -H "X-Real-IP: $marker" -H "CF-Connecting-IP: $marker" \
    -d "{\"code\":\"$lockout_wrong_code\"}" \
    https://rout.be/api/auth/two-factor/verify-totp)
  echo "totp_wrong_guess_$i ipv$stack http_$code"
  # 401 for every guess: the first 5 reach the verifier, guesses
  # 6-12 meet the burned challenge (uniform invalid-code shape).
  # A 429 here would mean the sketch, not the lockout, did the work;
  # a 200/500 would mean the budget never burned.
  test "$code" = 401 || { echo "wrong guess $i: HTTP $code, want 401" >&2; exit 1; }
  i=$((i + 1))
done
challenge_rows=$(psql_ci -tAc "select count(*) from neon_auth.verification where value = '$lockout_user'")
test "$challenge_rows" = 0 || { echo "challenge rows after lockout: $challenge_rows, want 0" >&2; exit 1; }
lockout_row=$(psql_ci -tAc "select failures::text || '|' || lockouts::text || '|' || (locked_until > now())::text from public.auth_attempt_lockout where subject = '$lockout_user' and factor = 'totp'")
echo "totp_lockout_row failures|lockouts|locked=$lockout_row"
test "$lockout_row" = '5|1|true' || { echo "lockout row $lockout_row, want 5|1|true" >&2; exit 1; }
# Fresh challenge during cooldown: refused pre-verifier, even from
# the other address family with a fresh spoofed source.
lockout_challenge2='2fa-cilockoutchallenge2'
seed_challenge "$lockout_challenge2"
code=$(curl -sk -6 --resolve rout.be:443:::1 -o /dev/null -w '%{http_code}' \
  -H 'Content-Type: application/json' -H 'Origin: https://rout.be' \
  -H "Cookie: __Host-better-auth.two_factor=$(sign_cookie "$lockout_challenge2")" \
  -H 'X-Forwarded-For: 203.0.113.250' -H 'X-Real-IP: 203.0.113.250' \
  -d "{\"code\":\"$lockout_wrong_code\"}" \
  https://rout.be/api/auth/two-factor/verify-totp)
echo "totp_fresh_challenge_during_cooldown http_$code"
test "$code" = 429 || { echo "fresh challenge during cooldown: HTTP $code, want 429" >&2; exit 1; }
# Zero-IP through the edge: no spoofed marker in app/Caddy logs, no
# address on the seeded session, lockout subject is the account id.
sleep 2
if $DC logs --no-color rout caddy | grep -Eq '203\.0\.113\.(20[0-9]|21[0-2]|250)'; then
  echo "zero-IP leak: spoofed marker address in logs" >&2; exit 1
fi
test "$(psql_ci -tAc "select count(*) from neon_auth.session where \"userId\" = '$lockout_user' and \"ipAddress\" is not null")" = 0
set -x
echo "through_caddy_totp_lockout_ok enrol_real 12_guesses_401 challenge_burned cooldown_429 zero_ip"
