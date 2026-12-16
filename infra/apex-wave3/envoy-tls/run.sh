#!/usr/bin/env bash
# Envoy TLS staging-prep proof (Apex wave3): digest-pinned Envoy
# (same pin as wave2), throwaway CA/server/client/rogue certs,
# production TLS profile + admin mTLS shape on loopback.
# Requires docker, openssl, python3. CI only; deploys nothing.
set -euo pipefail
ENVOY_IMAGE="envoyproxy/envoy@sha256:764744499999f43faf0c5bc791c3cc81b62c2b9b5bc1b5828e1bc681647c170c"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
WORK="/tmp/rout-envoy-tls"
rm -rf "$WORK"; mkdir -p "$WORK"; chmod 777 "$WORK"
UP_PID="" ENVOY_CID=""
cleanup() {
  [ -n "$ENVOY_CID" ] && docker rm -f "$ENVOY_CID" >/dev/null 2>&1 || true
  [ -n "$UP_PID" ] && kill "$UP_PID" 2>/dev/null || true
}
trap cleanup EXIT

# Throwaway PKI: server CA chain is self-signed server cert;
# client-ca signs the admin client; rogue CA signs the attacker.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=staging.rout.be" -addext "subjectAltName=DNS:staging.rout.be" \
  -keyout "$WORK/server.key" -out "$WORK/server.crt" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=rout-admin-client-ca" \
  -keyout "$WORK/client-ca.key" -out "$WORK/client-ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=jona-admin" \
  -keyout "$WORK/client.key" -out "$WORK/client.csr" 2>/dev/null
openssl x509 -req -days 1 -CA "$WORK/client-ca.crt" -CAkey "$WORK/client-ca.key" \
  -CAcreateserial -in "$WORK/client.csr" -out "$WORK/client.crt" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=rogue-ca" -keyout "$WORK/rogue-ca.key" -out "$WORK/rogue-ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=jona-admin" \
  -keyout "$WORK/rogue.key" -out "$WORK/rogue.csr" 2>/dev/null
openssl x509 -req -days 1 -CA "$WORK/rogue-ca.crt" -CAkey "$WORK/rogue-ca.key" \
  -CAcreateserial -in "$WORK/rogue.csr" -out "$WORK/rogue.crt" 2>/dev/null
chmod 644 "$WORK"/*.crt "$WORK"/*.key
echo "throwaway PKI generated in $WORK"

command -v docker >/dev/null || { echo "docker required" >&2; exit 1; }
docker pull -q "$ENVOY_IMAGE" >/dev/null
docker run --rm "$ENVOY_IMAGE" --version
docker run --rm --network host \
  -v "$REPO/infra/apex-wave3/envoy-tls/envoy-tls.yaml:/etc/envoy/envoy.yaml:ro" \
  -v "$WORK:/tmp/rout-envoy-tls" \
  "$ENVOY_IMAGE" --mode validate -c /etc/envoy/envoy.yaml
echo "envoy validate: TLS staging config OK"
python3 "$REPO/infra/apex-wave3/envoy-tls/upstream.py" & UP_PID=$!
ENVOY_CID="$(docker run -d --network host \
  -v "$REPO/infra/apex-wave3/envoy-tls/envoy-tls.yaml:/etc/envoy/envoy.yaml:ro" \
  -v "$WORK:/tmp/rout-envoy-tls" \
  "$ENVOY_IMAGE" -c /etc/envoy/envoy.yaml --log-level warning)"
for i in $(seq 1 30); do
  curl -sk -m 2 https://127.0.0.1:10443/ >/dev/null 2>&1 && break
  sleep 1
  [ "$i" = 30 ] && { docker logs "$ENVOY_CID" >&2; exit 1; }
done
# The readiness curl hit upstream once; reset the counter so
# test_tls.py counts only its own requests.
echo 0 > "$WORK/upstream-hits"
echo "envoy TLS up, running assertions"
cd "$REPO"
python3 infra/apex-wave3/envoy-tls/test_tls.py
