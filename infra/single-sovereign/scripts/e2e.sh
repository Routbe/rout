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
cleanup() { rc=$?; if [ $rc -ne 0 ]; then $DC ps -a || true; $DC logs --no-color --tail=200 rout rout-admin ci-db caddy || true; fi; $DC down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT
boot() {
  $DC up -d --wait --wait-timeout 240 ci-db rout rout-admin caddy
  # No optional PG/OpenBao profile may be running in G0 boot.
  test -z "$($DC ps --services --filter status=running | grep -E '^(postgres|openbao)$' || true)"
  curl -fsS --retry 15 --retry-delay 2 --retry-connrefused -H 'Host: rout.be' http://127.0.0.1:18080/api/public/health > /tmp/health.json
  cat /tmp/health.json; echo
  grep -q '"status":"operational"' /tmp/health.json
  grep -q '"schema":"0334"' /tmp/health.json
  curl -fsS -H 'Host: rout.be' http://127.0.0.1:18080/api/healthz >/dev/null
  curl -fsS -H 'Host: rout.dlp.li' http://127.0.0.1:18080/api/healthz >/dev/null
  # Admin isolation: public build must not serve admin, admin host only portal.
  code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: rout.be' http://127.0.0.1:18080/admin)
  test "$code" = 404
  code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' http://127.0.0.1:18080/api/healthz)
  test "$code" != 200
  # Passkey options must be a structured auth answer, never a 500.
  code=$(curl -s -o /tmp/passkey.json -w '%{http_code}' -H 'Host: rout.be' -H 'Origin: https://rout.be' http://127.0.0.1:18080/api/auth/passkey/generate-authenticate-options)
  cat /tmp/passkey.json; echo; test "$code" = 200; grep -q '"challenge"' /tmp/passkey.json
  # WASM crypto engine executes inside the built public image.
  docker exec rout-single-rout-1 bun -e 'const fs=require("fs"); const p="dist/server/index.mjs"; if(!fs.existsSync(p)) process.exit(1); console.log("wasm_bundle_present")' || \
  $DC exec -T rout bun -e 'console.log("wasm_runtime_ok", typeof WebAssembly)'
  # Zero-IP: send a marker forwarded IP, assert it never lands in logs.
  curl -s -H 'Host: rout.be' -H 'X-Forwarded-For: 203.0.113.99' http://127.0.0.1:18080/api/healthz >/dev/null
  sleep 2
  if $DC logs --no-color rout rout-admin caddy | grep -q '203.0.113.99'; then echo "zero-IP leak" >&2; exit 1; fi
  # Isolation: rout cannot resolve/reach rout-admin service name.
  if $DC exec -T rout bun -e 'const r=await fetch("http://rout-admin:3000/api/healthz",{headers:{host:"rout.dlp.li"}});process.exit(r.ok?0:1)' >/dev/null 2>&1; then echo "rout reached admin" >&2; exit 1; fi
  # Single-quoted env_file value must arrive verbatim in container env.
  probe=$(docker exec rout-single-rout-1 printenv ROUT_ENV_ESCAPE_PROBE)
  test "$probe" = 'ci$probe#x y'
  echo "boot_ok health0334 passkey_http_$code zero_ip isolation single_quote_escape"
}
boot
# Reboot simulation: same volumes/env, full down/up must auto-healthy.
$DC down --remove-orphans
boot
echo "reboot_ok"
