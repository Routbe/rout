#!/usr/bin/env bash
# Backup-diode container E2E (CI only, ephemeral, zero live impact):
# real OpenBao Transit (encrypt-only writer token, decrypt-only
# restore token) + real VersityGW S3 with Object Lock COMPLIANCE
# default retention, driving the production backup engine via
# crates/rout-crypto-core/examples/backup-diode-e2e.rs.
#
# Proves: seal/upload put-if-absent, overwrite refused, COMPLIANCE
# version-delete refused, retention-shortening refused, writer
# cannot decrypt, restore cannot encrypt, backend-file tamper
# detected before plaintext, restore via Transit, restore via
# 2-of-3 Shamir shares, 1 share refused.
#
# Honest limits: OpenBao dev mode (no Raft HA / Shamir unseal
# ceremony / mTLS) and VersityGW POSIX backend (Object Lock holds
# at the S3 API; a root attacker on the backend filesystem can
# still flip bytes — which is exactly the tamper this script then
# proves is detected, not prevented). MinIO's official image is
# no longer anonymously pullable (Docker Hub repo removed, quay.io
# auth-only since Sep 2026), hence VersityGW (Apache-2.0).
# Production bucket/keys/ceremony stay separate-akkoord activation.
set -eEuo pipefail
umask 077

SUFFIX="$$-$RANDOM"
NET="rout-backup-diode-$SUFFIX"
BAO="backup-diode-openbao-$SUFFIX"
VGW="backup-diode-versitygw-$SUFFIX"
# Same digest-pinned OpenBao as infra/chaos/run-openbao-isolation.sh.
BAO_IMAGE="openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9"
# Digest recorded from the first CI run (RepoDigests print below
# stays as a drift check).
VGW_IMAGE="${VGW_IMAGE:-versity/versitygw:v1.9.0@sha256:eb7f786fcd91e72194e48fcf1ac16302d686bf8e3a71434bdbc067a6efd3fdc7}"
ROOT_TOKEN="ci-root-$(openssl rand -hex 16)"
export S3_ACCESS_KEY="ciwriter$(openssl rand -hex 4)"
export S3_SECRET_KEY="$(openssl rand -hex 24)"
export S3_BUCKET="rout-backup-diode-ci"
export BAO_TRANSIT_KEY="rout-backup"
WORK="$(mktemp -d)"
mkdir -p "$WORK/objects" "$WORK/versions" "$WORK/iam"
export STATE_FILE="$WORK/state.env"

log() { echo "ok $*"; }
fail() { echo "FAIL $*" >&2; exit 1; }
cleanup() {
  docker rm -f "$BAO" "$VGW" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  # Backend files are container-root-owned; sudo fallback, and
  # cleanup must never mask the e2e verdict.
  rm -rf "$WORK" 2>/dev/null || sudo -n rm -rf "$WORK" 2>/dev/null || true
  return 0
}
trap cleanup EXIT
trap 'docker logs --tail 30 "$BAO" 2>&1 | grep -vE "Unseal Key|Root Token" >&2 || true; docker logs --tail 30 "$VGW" >&2 || true' ERR

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
E2E_BIN="$repo_root/crates/rout-crypto-core/target/debug/examples/backup-diode-e2e"
[ -x "$E2E_BIN" ] || fail "e2e example not built: $E2E_BIN"

docker network create "$NET" >/dev/null
docker run -d --name "$BAO" --network "$NET" --network-alias openbao \
  --cap-add=IPC_LOCK -p 127.0.0.1::8200 \
  -e BAO_DEV_ROOT_TOKEN_ID="$ROOT_TOKEN" \
  -e BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200 \
  "$BAO_IMAGE" server -dev >/dev/null
docker run -d --name "$VGW" --network "$NET" -p 127.0.0.1::7070 \
  -e ROOT_ACCESS_KEY="$S3_ACCESS_KEY" -e ROOT_SECRET_KEY="$S3_SECRET_KEY" \
  -v "$WORK/objects:/data/objects" -v "$WORK/versions:/data/versions" \
  "$VGW_IMAGE" --port :7070 --region us-east-1 \
  posix --versioning-dir /data/versions /data/objects >/dev/null
docker image inspect "$VGW_IMAGE" --format 'versitygw_repo_digests={{join .RepoDigests ","}}' || true

export BAO_ADDR="127.0.0.1:$(docker port "$BAO" 8200/tcp | sed 's/.*://')"
export S3_ADDR="127.0.0.1:$(docker port "$VGW" 7070/tcp | sed 's/.*://')"

bao() {
  docker run --rm -i --network "$NET" \
    -e BAO_ADDR=http://openbao:8200 -e BAO_TOKEN="$ROOT_TOKEN" \
    --entrypoint bao "$BAO_IMAGE" "$@"
}
for _ in $(seq 1 60); do bao status >/dev/null 2>&1 && break; sleep 1; done
bao status -format=json | grep -qE '"sealed": ?false' || fail "openbao never healthy"
for _ in $(seq 1 60); do
  python3 -c "import socket,sys; s=socket.socket(); s.settimeout(2); sys.exit(s.connect_ex(('$S3_ADDR'.split(':')[0], int('$S3_ADDR'.split(':')[1]))))" 2>/dev/null && break
  sleep 1
done
log containers_up

# Transit key + least-privilege policies + scoped tokens.
bao secrets enable transit >/dev/null 2>&1 || true
bao write "transit/keys/$BAO_TRANSIT_KEY" type=aes256-gcm96 derived=true \
  exportable=false allow_plaintext_backup=false >/dev/null
printf 'path "transit/encrypt/%s" { capabilities = ["update"] }\n' "$BAO_TRANSIT_KEY" \
  | bao policy write backup-writer - >/dev/null
printf 'path "transit/decrypt/%s" { capabilities = ["update"] }\n' "$BAO_TRANSIT_KEY" \
  | bao policy write backup-restore - >/dev/null
token_for() {
  bao token create -policy="$1" -ttl=30m -format=json \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["auth"]["client_token"])'
}
export BAO_WRITER_TOKEN="$(token_for backup-writer)"
export BAO_RESTORE_TOKEN="$(token_for backup-restore)"
[ -n "$BAO_WRITER_TOKEN" ] && [ -n "$BAO_RESTORE_TOKEN" ] || fail "scoped tokens missing"
log transit_key_and_scoped_tokens

run_e2e() {
  S3_DATE="$(date -u +%Y%m%dT%H%M%SZ)" "$E2E_BIN" "$1"
}

run_e2e setup-bucket
run_e2e seal
run_e2e attack
run_e2e restore-transit
run_e2e restore-shamir

# Backend tamper: flip one byte in the chunk object file on the
# POSIX backend (root-on-backend attacker). Restore must detect
# it via content hash before any plaintext; flip back and the
# same object must restore cleanly again.
chunk0_key="$(sed -n 's/^chunk0_key=//p' "$STATE_FILE")"
chunk_file="$WORK/objects/$S3_BUCKET/$chunk0_key"
[ -f "$chunk_file" ] || chunk_file="$(find "$WORK/objects" -name "$(basename "$chunk0_key")" -type f | head -n1)"
[ -n "$chunk_file" ] && [ -f "$chunk_file" ] || fail "chunk backend file not found under $WORK/objects"
# Container writes backend files as root; flip via sudo (GH
# runner passwordless) with plain fallback.
flip_byte() {
  local py='import sys; p=sys.argv[1]; d=bytearray(open(p,"rb").read()); d[0]^=0xFF; open(p,"wb").write(d)'
  python3 -c "$py" "$1" 2>/dev/null || sudo -n python3 -c "$py" "$1"
}
flip_byte "$chunk_file"
run_e2e restore-transit-expect-tamper
flip_byte "$chunk_file"
run_e2e restore-transit
log tamper_detected_and_recovered

echo "BACKUP_DIODE_E2E_PASS transit=real object_lock=compliance overwrite=refused delete=refused tamper=detected restore=transit+2of3"
