#!/usr/bin/env bash
# Offline pgBackRest WAL + PITR drill against a local S3 store
# with Object Lock COMPLIANCE (prep for #325, WORM-PROOF.md).
#
# Real containers, no mocks, no external network target:
#   SeaweedFS (S3, versioning + Object Lock) on loopback
#   <- TLS proxy with drill CA (pgBackRest verifies the chain)
#   <- pgBackRest (repo cipher aes-256-cbc, stanza rout)
#   <- PostgreSQL 18 source (archive_mode=on, archive-push)
# Full backup -> WAL inserts -> point-in-time restore into a
# fresh cluster at a captured timestamp (row after the target
# must be absent, rows before it present) -> negative proofs on
# the locked WAL object: delete of the locked version refused,
# retention shortening refused, overwrite creates a new version
# while the locked original stays byte-identical by version ID.
#
# Honest scope: this proves the pgBackRest/PITR mechanics and
# S3 Object Lock COMPLIANCE semantics against a local store. It
# does NOT prove Scaleway Object Lock, IAM-without-delete, or a
# production restore; WORM-PROOF.md's canary against the real
# bucket stays that gate. All credentials/passphrases are
# ephemeral CI fixtures generated here, never printed.
set -euo pipefail

PG_IMAGE="postgres:18.1-alpine@sha256:d326bec58d3de8d239df60475941522342723934a2598ae59a0281f077681462"
# SeaweedFS: MinIO community images are no longer anonymously
# pullable (Docker Hub repo removed, quay.io 401), so the local
# Object Lock store is SeaweedFS, digest-pinned.
S3_IMAGE="chrislusf/seaweedfs:4.55@sha256:7ca46aeae2f223b37e5d91593c17ab37738eec6df6ab69b48a0487f7643342b9"
DRILL_IMAGE="rout-pg-pitr:ci"
SRC="rout-pitr-src"; DST="rout-pitr-dst"; S3C="rout-pitr-s3"
SRC_PORT=54341; DST_PORT=54342; S3_PORT=8333; TLS_PORT=18443
WORK="$(mktemp -d)"; CHECKS=0; PROXY_PID=""
pass() { CHECKS=$((CHECKS + 1)); echo "PASS $CHECKS: $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }
cleanup() {
  docker rm -f "$SRC" "$DST" "$S3C" >/dev/null 2>&1 || true
  docker volume rm rout-pitr-dst-data >/dev/null 2>&1 || true
  [ -n "$PROXY_PID" ] && kill "$PROXY_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT
rand_hex() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
SRC_PW="$(rand_hex)"; DST_PW="$(rand_hex)"
export S3_ACCESS_KEY="routdrill$(rand_hex | cut -c1-12)"
export S3_SECRET_KEY="$(rand_hex)$(rand_hex)"
export S3_BUCKET="rout-worm-drill" S3_REGION="us-east-1"
export S3_ENDPOINT="127.0.0.1:$S3_PORT"
CIPHER_PASS="$(rand_hex)$(rand_hex)"
HERE="infra/postgres-eu/restore-drill"
s3() { python3 "$HERE/s3.py" "$@"; }

echo "== build PG18 + pgBackRest image (digest-pinned base) =="
docker build -q -f "$HERE/Dockerfile.pitr" -t "$DRILL_IMAGE" "$HERE" >/dev/null
PGBR_VERSION="$(docker run --rm "$DRILL_IMAGE" pgbackrest version)"
echo "pgbackrest: $PGBR_VERSION"
pass "drill image built from pinned PG18 base, pgBackRest present"

echo "== local S3 store with Object Lock =="
cat > "$WORK/s3.json" <<JSON
{"identities":[{"name":"admin","credentials":[{"accessKey":"$S3_ACCESS_KEY","secretKey":"$S3_SECRET_KEY"}],"actions":["Admin","Read","Write","List","Tagging"]}]}
JSON
docker pull -q "$S3_IMAGE" >/dev/null
echo "s3 image digest: $(docker image inspect "$S3_IMAGE" --format '{{index .RepoDigests 0}}')"
docker run -d --name "$S3C" --network host \
  -v "$WORK/s3.json:/etc/seaweedfs/s3.json:ro" \
  "$S3_IMAGE" server -filer -s3 -s3.port=$S3_PORT \
  -s3.config=/etc/seaweedfs/s3.json \
  -ip=127.0.0.1 -ip.bind=0.0.0.0 -dir=/data \
  -master.volumeSizeLimitMB=1024 -volume.max=8 >/dev/null
for _ in $(seq 1 60); do
  # Any HTTP answer (403 unsigned is expected) means S3 is up.
  CODE="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$S3_PORT/" || true)"
  [ "$CODE" != "000" ] && break
  sleep 2
done
[ "${CODE:-000}" != "000" ] || { docker logs "$S3C" | tail -n 30; fail "S3 store did not come up"; }
s3 create-bucket-lock
pass "bucket created with Object Lock enabled at creation"
s3 put-lock-config 1
LOCK_CFG="$(s3 get-lock-config)"
echo "$LOCK_CFG" | grep -q "COMPLIANCE" || fail "default retention is not COMPLIANCE: $LOCK_CFG"
pass "bucket default retention read back: COMPLIANCE 1 day"
CANARY_OUT="$(s3 put canary.txt rout-worm-canary)"
CANARY_VER="$(echo "$CANARY_OUT" | sed -n 's/.*version=\([^ ]*\).*/\1/p')"
[ -n "$CANARY_VER" ] || fail "canary put returned no version id: $CANARY_OUT"
RET="$(s3 get-retention canary.txt "$CANARY_VER")"
echo "$RET" | grep -q "COMPLIANCE" || fail "canary retention not COMPLIANCE: $RET"
pass "canary object version carries COMPLIANCE retention"
if s3 delete-version canary.txt "$CANARY_VER" >"$WORK/del.out" 2>&1; then
  fail "delete of locked canary version succeeded"
fi
pass "negative: delete of locked version refused ($(cat "$WORK/del.out"))"
if s3 shorten-retention canary.txt "$CANARY_VER" >"$WORK/short.out" 2>&1; then
  fail "shortening COMPLIANCE retention succeeded"
fi
pass "negative: shortening COMPLIANCE retention refused ($(cat "$WORK/short.out"))"

echo "== TLS proxy (drill CA, pgBackRest verifies chain) =="
openssl req -x509 -newkey rsa:2048 -keyout "$WORK/ca.key" -out "$WORK/ca.crt" \
  -days 1 -nodes -subj "/CN=rout-pitr-drill-ca" \
  -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1
openssl req -newkey rsa:2048 -keyout "$WORK/srv.key" -out "$WORK/srv.csr" \
  -nodes -subj "/CN=localhost" >/dev/null 2>&1
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' > "$WORK/srv.ext"
openssl x509 -req -in "$WORK/srv.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" \
  -CAcreateserial -out "$WORK/srv.crt" -days 1 -extfile "$WORK/srv.ext" >/dev/null 2>&1
python3 "$HERE/tls_proxy.py" $TLS_PORT $S3_PORT "$WORK/srv.crt" "$WORK/srv.key" &
PROXY_PID=$!
sleep 1
TLS_CODE="$(curl -s --cacert "$WORK/ca.crt" -o /dev/null -w '%{http_code}' \
  "https://127.0.0.1:$TLS_PORT/" || true)"
[ "$TLS_CODE" != "000" ] || fail "TLS proxy does not serve a verifiable chain"
pass "TLS proxy up, certificate verifies against drill CA"

write_pgbackrest_conf() { # container pg1-path pg1-port
  docker cp "$WORK/ca.crt" "$1:/etc/pgbackrest/ca.crt"
  docker exec -i "$1" sh -c 'cat > /etc/pgbackrest/pgbackrest.conf' <<CONF
[global]
repo1-type=s3
repo1-path=/pgbackrest
repo1-s3-bucket=$S3_BUCKET
repo1-s3-endpoint=127.0.0.1
repo1-storage-port=$TLS_PORT
repo1-s3-region=$S3_REGION
repo1-s3-uri-style=path
repo1-s3-key=$S3_ACCESS_KEY
repo1-s3-key-secret=$S3_SECRET_KEY
repo1-storage-ca-file=/etc/pgbackrest/ca.crt
repo1-cipher-type=aes-256-cbc
repo1-cipher-pass=$CIPHER_PASS
repo1-retention-full=2
compress-type=zst
start-fast=y
process-max=2
log-level-console=info
log-level-file=off
lock-path=/tmp/pgbackrest-lock
[rout]
pg1-path=$2
pg1-port=$3
pg1-user=postgres
pg1-database=rout
CONF
  docker exec "$1" sh -c 'chown postgres:postgres /etc/pgbackrest/pgbackrest.conf /etc/pgbackrest/ca.crt; chmod 640 /etc/pgbackrest/pgbackrest.conf; mkdir -p /tmp/pgbackrest-lock; chown postgres:postgres /tmp/pgbackrest-lock'
}
psql_src() { docker exec -i "$SRC" psql -U postgres -d rout -p $SRC_PORT -v ON_ERROR_STOP=1 "$@"; }

echo "== source cluster with WAL archiving to locked repo =="
# Start asleep, write the pgBackRest config first, then launch
# PostgreSQL through its entrypoint: archiving must never run
# before the repo config exists (initdb-phase archive failures
# would poison pg_stat_archiver for the whole drill).
docker run -d --name "$SRC" --network host \
  -e POSTGRES_PASSWORD="$SRC_PW" -e POSTGRES_DB=rout \
  "$DRILL_IMAGE" sleep infinity >/dev/null
write_pgbackrest_conf "$SRC" /var/lib/postgresql/18/docker $SRC_PORT
docker exec -d "$SRC" docker-entrypoint.sh postgres \
  -c port=$SRC_PORT -c listen_addresses=127.0.0.1 \
  -c wal_level=replica -c archive_mode=on \
  -c archive_command='pgbackrest --stanza=rout archive-push %p' \
  -c archive_timeout=0 -c max_wal_senders=3
for _ in $(seq 1 60); do
  docker exec "$SRC" pg_isready -U postgres -d rout -p $SRC_PORT >/dev/null 2>&1 && break
  sleep 2
done
docker exec "$SRC" pg_isready -U postgres -d rout -p $SRC_PORT >/dev/null \
  || { docker logs "$SRC" | tail -n 30; fail "source cluster did not become ready"; }
SRC_DATA="$(psql_src -qAtc 'SHOW data_directory')"
echo "source data_directory: $SRC_DATA"
[ "$SRC_DATA" = "/var/lib/postgresql/18/docker" ] \
  || fail "pinned image data_directory moved to $SRC_DATA; update pg1-path"
docker exec -u postgres "$SRC" pgbackrest --stanza=rout stanza-create
docker exec -u postgres "$SRC" pgbackrest --stanza=rout check
pass "stanza-create + check against locked encrypted S3 repo"
# Archive attempts before the stanza existed necessarily failed;
# baseline the counter so the drill asserts zero NEW failures
# for the backup + WAL + PITR window that follows.
FAILED_BASELINE="$(psql_src -qAtc 'SELECT failed_count FROM pg_stat_archiver')"
echo "archiver failures before stanza-create (baseline): $FAILED_BASELINE"

psql_src >/dev/null <<'SQL'
CREATE TABLE public.pitr_probe (id int PRIMARY KEY, note text NOT NULL);
INSERT INTO public.pitr_probe VALUES (1, 'before-backup');
SQL
docker exec -u postgres "$SRC" pgbackrest --stanza=rout --type=full backup
pass "full backup to Object Lock COMPLIANCE repo (cipher aes-256-cbc)"
psql_src -qc "INSERT INTO public.pitr_probe VALUES (2, 'after-backup-keep')"
sleep 2
TARGET="$(psql_src -qAtc "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US')")"
echo "PITR target (UTC): $TARGET"
sleep 2
psql_src -qc "INSERT INTO public.pitr_probe VALUES (3, 'after-target-drop')"
psql_src -qc "SELECT pg_switch_wal()" >/dev/null
# Wait until the archiver has pushed everything (no failures).
for _ in $(seq 1 30); do
  read -r ARCHIVED FAILED < <(psql_src -qAtc \
    "SELECT archived_count || ' ' || failed_count FROM pg_stat_archiver")
  [ "$FAILED" = "$FAILED_BASELINE" ] || { docker logs "$SRC" | tail -n 30; fail "new WAL archiver failures: baseline $FAILED_BASELINE now $FAILED"; }
  PENDING="$(psql_src -qAtc "SELECT count(*) FROM pg_stat_archiver WHERE last_archived_wal IS NULL")"
  # archive-push is synchronous; a switched segment archives in seconds.
  sleep 2
  NEW_ARCHIVED="$(psql_src -qAtc 'SELECT archived_count FROM pg_stat_archiver')"
  [ "$NEW_ARCHIVED" = "$ARCHIVED" ] && [ "$ARCHIVED" -gt 0 ] && break
done
echo "archived WAL segments: $ARCHIVED, failures: $FAILED (baseline $FAILED_BASELINE)"
[ "$ARCHIVED" -gt 0 ] || fail "no WAL segment was archived"
pass "WAL archived to locked repo, zero new archiver failures"
docker exec -u postgres "$SRC" pgbackrest --stanza=rout info

echo "== PITR restore into fresh cluster at target time =="
docker volume create rout-pitr-dst-data >/dev/null
docker run -d --name "$DST" --network host \
  -v rout-pitr-dst-data:/restore-data \
  -e POSTGRES_PASSWORD="$DST_PW" \
  "$DRILL_IMAGE" sleep infinity >/dev/null
docker exec "$DST" sh -c 'chown postgres:postgres /restore-data; chmod 700 /restore-data'
write_pgbackrest_conf "$DST" /restore-data $DST_PORT
docker exec -u postgres "$DST" pgbackrest --stanza=rout \
  --type=time "--target=$TARGET+00" --target-action=promote restore
pass "pgBackRest restore completed (base backup + WAL replay to target)"
docker exec -u postgres "$DST" sh -c \
  "pg_ctl -D /restore-data -l /tmp/pg-restore.log -o '-p $DST_PORT -c listen_addresses=127.0.0.1 -c archive_mode=off' -w start" \
  || { docker exec "$DST" cat /tmp/pg-restore.log | tail -n 40; fail "restored cluster did not start"; }
for _ in $(seq 1 60); do
  docker exec "$DST" pg_isready -U postgres -d rout -p $DST_PORT >/dev/null 2>&1 && break
  sleep 2
done
ROWS="$(docker exec "$DST" psql -U postgres -d rout -p $DST_PORT -qAtc \
  "SELECT string_agg(note, ',' ORDER BY id) FROM public.pitr_probe")"
echo "restored rows: $ROWS"
[ "$ROWS" = "before-backup,after-backup-keep" ] \
  || fail "PITR rows wrong (want before-backup,after-backup-keep; after-target-drop must be absent)"
pass "PITR exact: pre-target rows present, post-target row absent"

echo "== negative proofs on the locked WAL object =="
WAL_LINE="$(s3 list-versions pgbackrest/archive/ | grep -E 'archive/rout/.*\.zst ' | head -n 1 || true)"
[ -n "$WAL_LINE" ] || { s3 list-versions pgbackrest/ | head -n 20; fail "no archived WAL object found in repo"; }
WAL_KEY="$(echo "$WAL_LINE" | awk '{print $1}')"
WAL_VER="$(echo "$WAL_LINE" | awk '{print $2}')"
echo "locked WAL object: $WAL_KEY version $WAL_VER"
WAL_SHA_BEFORE="$(s3 get-sha256 "$WAL_KEY" "$WAL_VER" | head -n 1)"
if s3 delete-version "$WAL_KEY" "$WAL_VER" >"$WORK/waldel.out" 2>&1; then
  fail "delete of locked WAL version succeeded"
fi
pass "negative: delete of locked WAL version refused ($(cat "$WORK/waldel.out"))"
if s3 shorten-retention "$WAL_KEY" "$WAL_VER" >"$WORK/walshort.out" 2>&1; then
  fail "shortening locked WAL retention succeeded"
fi
pass "negative: shortening locked WAL retention refused ($(cat "$WORK/walshort.out"))"
# Tamper attempt: overwrite the WAL key with garbage. Versioning
# must keep the locked original byte-identical under its version.
s3 put "$WAL_KEY" "tampered-wal-garbage" >/dev/null
WAL_SHA_AFTER="$(s3 get-sha256 "$WAL_KEY" "$WAL_VER" | head -n 1)"
[ "$WAL_SHA_BEFORE" = "$WAL_SHA_AFTER" ] \
  || fail "locked WAL version bytes changed after overwrite tamper"
pass "negative: overwrite tamper cannot alter locked WAL version (sha256 unchanged)"

echo "PITR/WORM DRILL PASS: $CHECKS checks (incl. negatives), teardown via trap"
