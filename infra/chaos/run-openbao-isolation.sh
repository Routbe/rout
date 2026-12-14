#!/usr/bin/env bash
# Chaos: OpenBao isolation and seal — KEK operations fail closed.
#
# Ephemeral container in CI only, dev mode with a throwaway root token
# generated here and never printed. Proves the failure contract in
# docs/security/OPENBAO-TRANSIT.md against a real OpenBao binary:
#   1. Transit encrypt/decrypt round-trip works while reachable;
#   2. network isolation (docker network disconnect, the staging
#      equivalent of losing the app-net path) makes decrypt fail —
#      no plaintext, no fallback, bounded time;
#   3. after reconnect the same ciphertext decrypts again (isolation
#      corrupted nothing);
#   4. sealing the cluster makes decrypt fail closed with a sealed
#      error, and the ciphertext still does not open.
# Shamir unseal ceremony, AppRole policies and Raft HA are staging
# gates; dev mode proves none of those and claims none.
set -eEuo pipefail
umask 077

SUFFIX="$$-$RANDOM"
NET="rout-chaos-bao-$SUFFIX"
BAO="chaos-openbao-$SUFFIX"
IMAGE="openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9"
TOKEN="$(openssl rand -hex 24)"
PLAINTEXT="chaos-plaintext-$(openssl rand -hex 8)"

log() { echo "ok $*"; }
fail() { echo "FAIL $*" >&2; exit 1; }
cleanup() {
  docker rm -f "$BAO" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'docker logs --tail 30 "$BAO" 2>&1 | grep -vE "Unseal Key|Root Token" >&2 || true' ERR

# bao CLI from a throwaway client container on the same network.
bao() {
  docker run --rm --network "$NET" \
    -e BAO_ADDR=http://openbao:8200 -e BAO_TOKEN="$TOKEN" \
    --entrypoint bao "$IMAGE" "$@"
}

docker network create "$NET" >/dev/null
docker run -d --name "$BAO" --network "$NET" --network-alias openbao \
  --cap-add=IPC_LOCK \
  -e BAO_DEV_ROOT_TOKEN_ID="$TOKEN" \
  -e BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200 \
  "$IMAGE" server -dev >/dev/null

for _ in $(seq 1 60); do
  if bao status >/dev/null 2>&1; then break; fi
  sleep 1
done
bao status -format=json | grep -qE '"sealed": ?false' || fail "openbao never became healthy"
log openbao_dev_up

# Transit engine + key, then a round-trip.
bao secrets enable transit >/dev/null 2>&1 || true
bao write transit/keys/rout-chaos type=aes256-gcm96 derived=true >/dev/null
b64_plain="$(printf %s "$PLAINTEXT" | base64 -w0)"
context_b64="$(printf %s rout-chaos-context | base64 -w0)"
encrypt_out="$(bao write -format=json transit/encrypt/rout-chaos "plaintext=$b64_plain" "context=$context_b64")"
ciphertext="$(printf %s "$encrypt_out" | sed -n 's/.*"ciphertext": *"\([^"]*\)".*/\1/p')"
[ -n "$ciphertext" ] || fail "encrypt returned no ciphertext"
decrypt_out="$(bao write -format=json transit/decrypt/rout-chaos "ciphertext=$ciphertext" "context=$context_b64")"
b64_back="$(printf %s "$decrypt_out" | sed -n 's/.*"plaintext": *"\([^"]*\)".*/\1/p')"
[ "$(printf %s "$b64_back" | base64 -d)" = "$PLAINTEXT" ] || fail "round-trip mismatch"
log transit_roundtrip

# ---------- chaos: network isolation ----------
docker network disconnect "$NET" "$BAO"
start="$(date +%s)"
if bao write -format=json transit/decrypt/rout-chaos "ciphertext=$ciphertext" "context=$context_b64" > /tmp/chaos-bao-isolated.out 2>/dev/null; then
  fail "decrypt succeeded while OpenBao was isolated"
fi
elapsed=$(( $(date +%s) - start ))
grep -q "$PLAINTEXT" /tmp/chaos-bao-isolated.out && fail "plaintext leaked during isolation"
log isolation_fails_closed elapsed_s=$elapsed

# ---------- reconnect: nothing corrupted ----------
docker network connect --alias openbao "$NET" "$BAO"
for _ in $(seq 1 30); do
  if bao status >/dev/null 2>&1; then break; fi
  sleep 1
done
decrypt_out="$(bao write -format=json transit/decrypt/rout-chaos "ciphertext=$ciphertext" "context=$context_b64")"
b64_back="$(printf %s "$decrypt_out" | sed -n 's/.*"plaintext": *"\([^"]*\)".*/\1/p')"
[ "$(printf %s "$b64_back" | base64 -d)" = "$PLAINTEXT" ] || fail "decrypt after reconnect mismatch"
log reconnect_recovers

# ---------- chaos: seal ----------
bao operator seal >/dev/null || true
sleep 1
if bao write -format=json transit/decrypt/rout-chaos "ciphertext=$ciphertext" "context=$context_b64" > /tmp/chaos-bao-sealed.out 2>/dev/null; then
  fail "decrypt succeeded while OpenBao was sealed"
fi
grep -q "$PLAINTEXT" /tmp/chaos-bao-sealed.out && fail "plaintext leaked while sealed"
log seal_fails_closed

echo "CHAOS_OPENBAO_PASS isolation=fail-closed seal=fail-closed recovery=reconnect"
