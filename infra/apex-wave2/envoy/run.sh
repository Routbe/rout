#!/usr/bin/env bash
# Real-Envoy attack + soak proof (Apex wave2): digest-pinned Envoy
# container, raw-socket Rapid Reset / Slowloris / header-flood, then
# a 3000-request soak with latency + RSS/fd leak metrics.
# Requires: docker, python3. CI only; deploys nothing.
set -euo pipefail
ENVOY_IMAGE="envoyproxy/envoy@sha256:764744499999f43faf0c5bc791c3cc81b62c2b9b5bc1b5828e1bc681647c170c"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
WORK="$(mktemp -d)"; chmod 777 "$WORK"
UP_PID="" ENVOY_CID=""
cleanup() {
  [ -n "$ENVOY_CID" ] && docker rm -f "$ENVOY_CID" >/dev/null 2>&1 || true
  [ -n "$UP_PID" ] && kill "$UP_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT
command -v docker >/dev/null || { echo "docker required" >&2; exit 1; }
docker pull -q "$ENVOY_IMAGE" >/dev/null
docker run --rm "$ENVOY_IMAGE" --version
docker run --rm --network host \
  -v "$REPO/infra/apex-wave2/envoy/envoy-attack.yaml:/etc/envoy/envoy.yaml:ro" \
  -v "$WORK:/tmp/rout-envoy-attack" \
  "$ENVOY_IMAGE" --mode validate -c /etc/envoy/envoy.yaml
echo "envoy validate: attack config OK"
python3 "$REPO/infra/apex-wave2/envoy/upstream.py" & UP_PID=$!
ENVOY_CID="$(docker run -d --network host \
  -v "$REPO/infra/apex-wave2/envoy/envoy-attack.yaml:/etc/envoy/envoy.yaml:ro" \
  -v "$WORK:/tmp/rout-envoy-attack" \
  "$ENVOY_IMAGE" -c /etc/envoy/envoy.yaml --log-level warning)"
for i in $(seq 1 30); do
  curl -s -m 2 http://127.0.0.1:10001/ >/dev/null 2>&1 && break
  sleep 1
  [ "$i" = 30 ] && { docker logs "$ENVOY_CID" >&2; exit 1; }
done
echo "envoy up, running attack + soak harness"
cd "$REPO"
python3 infra/apex-wave2/envoy/attack.py "$ENVOY_CID"
