#!/usr/bin/env bash
# Real-Envoy proof for the blue/green canary mechanics (PR #124
# rework): the digest-pinned Envoy container (1) validates the
# production infra/edge/envoy.yaml with throwaway certs, then
# (2) serves live loopback traffic through the test variant while
# filesystem-RDS weights flip blue -> green, green is killed
# (fault), and weights roll back to blue. Every phase asserts the
# actual response bodies; a config that merely parses is not proof.
#
# Requires: docker, curl, python3, openssl. CI only; deploys nothing.
set -euo pipefail

# envoyproxy/envoy v1.40.0, linux/amd64 manifest digest (index
# sha256:459f2a6404c340fe6afccd69d85527012d47f3c036765493e6f8f3113fa384de).
# Digest-pinned like every other image in infra/supply-chain/pins.json;
# mirror + Cosign/SBOM attestation still gate any node pull.
ENVOY_IMAGE="envoyproxy/envoy@sha256:764744499999f43faf0c5bc791c3cc81b62c2b9b5bc1b5828e1bc681647c170c"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
WORK="$(mktemp -d)"
BLUE_PID="" GREEN_PID="" ENVOY_CID=""
cleanup() {
  [ -n "$ENVOY_CID" ] && docker rm -f "$ENVOY_CID" >/dev/null 2>&1 || true
  [ -n "$BLUE_PID" ] && kill "$BLUE_PID" 2>/dev/null || true
  [ -n "$GREEN_PID" ] && kill "$GREEN_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

command -v docker >/dev/null || { echo "docker required" >&2; exit 1; }
docker pull -q "$ENVOY_IMAGE" >/dev/null
docker run --rm "$ENVOY_IMAGE" --version

# ---- 1. Validate the production config with throwaway certs ----
SECRETS="$WORK/secrets" RUNTIME="$WORK/rout-envoy" LOGS="$WORK/log"
mkdir -p "$SECRETS/edge" "$SECRETS/admin-client-ca" "$SECRETS/service-ca" \
  "$RUNTIME" "$LOGS"
mkca() { # name dir
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$2/ca.key" -out "$2/chain.crt" -subj "/CN=$1"
}
mkleaf() { # ca-dir out-prefix cn san
  openssl req -newkey rsa:2048 -nodes -keyout "$2.key" \
    -subj "/CN=$3" -out "$WORK/leaf.csr"
  printf 'subjectAltName=DNS:%s\n' "$4" > "$WORK/leaf.ext"
  openssl x509 -req -in "$WORK/leaf.csr" -CA "$1/chain.crt" \
    -CAkey "$1/ca.key" -CAcreateserial -days 1 \
    -extfile "$WORK/leaf.ext" -out "$2.crt"
  cat "$2.crt" "$1/chain.crt" > "$2-chain.crt"
}
mkca edge-ca "$SECRETS/edge"
mkleaf "$SECRETS/edge" "$SECRETS/edge/public" rout.be rout.be
mkleaf "$SECRETS/edge" "$SECRETS/edge/admin" rout.dlp.li rout.dlp.li
mkca admin-client-ca "$SECRETS/admin-client-ca"
mkca service-ca "$SECRETS/service-ca"
mkleaf "$SECRETS/service-ca" "$SECRETS/service-ca/client-rout_edge" \
  rout-edge app.app.internal
# CRL for the admin client CA (Envoy parses it at validate time).
mkdir -p "$WORK/ca-db/newcerts"; touch "$WORK/ca-db/index.txt"; echo 1000 > "$WORK/ca-db/serial"
cat > "$WORK/ca.cnf" <<EOF
[ca]
default_ca = rout_ca
[rout_ca]
database = $WORK/ca-db/index.txt
serial = $WORK/ca-db/serial
new_certs_dir = $WORK/ca-db/newcerts
certificate = $SECRETS/admin-client-ca/chain.crt
private_key = $SECRETS/admin-client-ca/ca.key
default_md = sha256
default_crl_days = 1
policy = rout_policy
[rout_policy]
commonName = supplied
EOF
openssl ca -config "$WORK/ca.cnf" -gencrl \
  -out "$SECRETS/admin-client-ca/crl.pem"
# Shared active-active session-ticket keys (Exit F): the production
# config references ticket-key-current/previous (exactly 80 bytes
# each, Envoy/BoringSSL size; rotation contract in
# infra/scripts/ticket-key-rotation.py). Throwaway random keys for
# validate only, like the throwaway certs above.
openssl rand -out "$SECRETS/edge/ticket-key-current" 80
openssl rand -out "$SECRETS/edge/ticket-key-previous" 80
python3 "$REPO/infra/release/release_engine.py" render-rds \
  --green-pct 0 --out "$RUNTIME/rds.json"
# mktemp -d is 0700; the Envoy container user must traverse it to
# read the throwaway certs (else: "incomplete private key").
chmod 755 "$WORK" "$SECRETS" "$SECRETS"/* "$RUNTIME"
chmod 777 "$LOGS" # container user writes access.log (throwaway)
chmod 644 "$SECRETS"/*/* "$RUNTIME/rds.json"

docker run --rm \
  --add-host app-blue-1.app.internal:127.0.0.1 \
  --add-host app-blue-2.app.internal:127.0.0.1 \
  --add-host app-green-1.app.internal:127.0.0.1 \
  --add-host app-green-2.app.internal:127.0.0.1 \
  --add-host rout-admin-1.app.internal:127.0.0.1 \
  --add-host rout-admin-2.app.internal:127.0.0.1 \
  --add-host rout-admin-green-1.app.internal:127.0.0.1 \
  --add-host rout-admin-green-2.app.internal:127.0.0.1 \
  -v "$REPO/infra/edge/envoy.yaml:/etc/envoy/envoy.yaml:ro" \
  -v "$SECRETS:/run/rout-secrets:ro" \
  -v "$RUNTIME:/run/rout-envoy" \
  -v "$LOGS:/var/log/envoy" \
  "$ENVOY_IMAGE" --mode validate -c /etc/envoy/envoy.yaml
echo "envoy validate: production infra/edge/envoy.yaml OK"

# A deliberately broken config must fail validation (negative proof
# that validate is really parsing, not rubber-stamping).
sed 's/name: app_blue/name: app_blue_broken/' \
  "$REPO/infra/edge/envoy.yaml" > "$WORK/envoy-broken.yaml"
# (cluster rename alone is still valid YAML/config; break a type)
sed -i 's/type: STRICT_DNS/type: STRICT_DNS_BROKEN/' "$WORK/envoy-broken.yaml"
if docker run --rm \
  -v "$WORK/envoy-broken.yaml:/etc/envoy/envoy.yaml:ro" \
  -v "$SECRETS:/run/rout-secrets:ro" \
  -v "$RUNTIME:/run/rout-envoy" \
  -v "$LOGS:/var/log/envoy" \
  "$ENVOY_IMAGE" --mode validate -c /etc/envoy/envoy.yaml 2>/dev/null; then
  echo "envoy validate accepted a broken config" >&2; exit 1
fi
echo "envoy validate: broken config refused"

# ---- 2. Live blue/green traffic, fault, rollback ----
TESTDIR="$WORK/rout-envoy-test"; mkdir -p "$TESTDIR"
chmod 755 "$WORK"; chmod 777 "$TESTDIR" # container reads rds.json, binds admin.sock
write_rds() { # blue-weight green-weight (atomic rename, as in prod)
  python3 - "$1" "$2" "$TESTDIR/rds.json" <<'PY'
import json, os, sys
blue, green, path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
rds = {"resources": [{
    "@type": "type.googleapis.com/envoy.config.route.v3.RouteConfiguration",
    "name": "public_routes",
    "virtual_hosts": [{
        "name": "public_routes", "domains": ["*"],
        "routes": [{"match": {"prefix": "/"},
                    "request_headers_to_remove": ["x-forwarded-for", "x-real-ip"],
                    "route": {
            "weighted_clusters": {"total_weight": 100, "clusters": [
                {"name": "app_blue", "weight": blue},
                {"name": "app_green", "weight": green}]},
            "timeout": "5s"}}]}]}]}
tmp = path + ".tmp"
with open(tmp, "w") as fh:
    json.dump(rds, fh)
    fh.flush()
    os.fsync(fh.fileno())
os.replace(tmp, path)
os.chmod(path, 0o644)
PY
}
count_colour() { # colour requests -> count of matching 200 bodies
  local colour="$1" n="$2" hits=0 i body
  for i in $(seq 1 "$n"); do
    body="$(curl -s -m 3 http://127.0.0.1:10000/ || true)"
    [ "$body" = "$colour" ] && hits=$((hits + 1))
  done
  echo "$hits"
}
wait_for() { # colour: poll until 5/5 responses are that colour
  local colour="$1" tries=0
  while [ "$(count_colour "$colour" 5)" -ne 5 ]; do
    tries=$((tries + 1))
    if [ "$tries" -gt 30 ]; then
      echo "traffic never became $colour" >&2
      curl -s -i -m 3 http://127.0.0.1:10000/ >&2 || true
      docker logs "$ENVOY_CID" >&2 2>&1 | tail -20 || true
      exit 1
    fi
    sleep 1
  done
}

python3 "$REPO/infra/edge/test/upstream.py" blue 18081 & BLUE_PID=$!
python3 "$REPO/infra/edge/test/upstream.py" green 18082 & GREEN_PID=$!
write_rds 100 0
ENVOY_CID="$(docker run -d --network host \
  -v "$REPO/infra/edge/test/envoy-bluegreen.yaml:/etc/envoy/envoy.yaml:ro" \
  -v "$TESTDIR:/tmp/rout-envoy-test" \
  "$ENVOY_IMAGE" -c /etc/envoy/envoy.yaml --log-level warning)"
docker run --rm --network host \
  -v "$REPO/infra/edge/test/envoy-bluegreen.yaml:/etc/envoy/envoy.yaml:ro" \
  -v "$TESTDIR:/tmp/rout-envoy-test" \
  "$ENVOY_IMAGE" --mode validate -c /etc/envoy/envoy.yaml >/dev/null
echo "envoy validate: test blue/green config OK"

wait_for blue
[ "$(count_colour blue 20)" -eq 20 ] || { echo "100/0 not all blue" >&2; exit 1; }
echo "traffic 100/0: 20/20 blue"

write_rds 50 50; sleep 2
BLUE_HITS="$(count_colour blue 40)"; GREEN_HITS="$(count_colour green 40)"
echo "traffic 50/50: blue=$BLUE_HITS/40 green=$GREEN_HITS/40"
[ "$BLUE_HITS" -ge 5 ] && [ "$GREEN_HITS" -ge 5 ] \
  || { echo "50/50 did not split traffic" >&2; exit 1; }

write_rds 0 100
wait_for green
[ "$(count_colour green 20)" -eq 20 ] || { echo "0/100 not all green" >&2; exit 1; }
echo "traffic 0/100: 20/20 green (promoted)"

# Fault: green dies while it owns 100% of traffic.
kill "$GREEN_PID"; GREEN_PID=""
sleep 3
FAULT_OK="$(count_colour green 5)"
echo "fault: green killed at 0/100, green 200s now $FAULT_OK/5"
[ "$FAULT_OK" -eq 0 ] || { echo "dead green still serving" >&2; exit 1; }

# Rollback: atomic RDS rename back to blue, no Envoy restart.
write_rds 100 0
wait_for blue
[ "$(count_colour blue 20)" -eq 20 ] || { echo "rollback not all blue" >&2; exit 1; }
echo "rollback 100/0 after fault: 20/20 blue, same Envoy process"
docker logs "$ENVOY_CID" 2>&1 | tail -5 || true
echo "ENVOY BLUE/GREEN PROOF PASS"
