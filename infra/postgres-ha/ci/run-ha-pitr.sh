#!/usr/bin/env bash
# Ephemeral PostgreSQL 18 HA + PITR proof (Fase 5, track 1C).
#
# Synthetic data only, throwaway CA/certificates/passphrase, no
# production database, secret or network target. Proves at PostgreSQL
# level: mTLS verify-full (positive and negative), deny-by-default role
# probes, strict synchronous replication (remote_apply, commits
# block without the synchronous standby instead of degrading to
# async), replica promotion with the promoted primary still fenced
# until its peer returns, pgBackRest encrypted backup + WAL
# archiving, wrong-passphrase restore refusal,
# and PITR restore to a timestamp between a before/after row with
# row-count, hash-chain and RLS verification.
#
# Patroni/etcd orchestration itself is NOT proven here: strict mode
# in production is Patroni refusing to clear
# synchronous_standby_names, quorum is etcd leader election, and
# fencing is the watchdog reset; this script proves the PostgreSQL
# mechanism those controls rely on (names retained => commits block,
# remote_apply => acknowledged rows already applied on the standby).
# The production image (postgres + patroni + pgbackrest, digest-pinned and signed)
# does not exist yet, and a throwaway image would prove a different
# stack. That is a staging acceptance gate; see ../README.md.
set -eEuo pipefail
umask 077

HA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SUFFIX="$$-$RANDOM"
NET="rout-ha-ci-$SUFFIX"
IMAGE="rout-pg18-ha-ci:local"
PRIMARY="pg-primary-$SUFFIX"
REPLICA="pg-replica-$SUFFIX"
RESTORE="pg-restore-$SUFFIX"
VOL_PRIMARY="rout-ha-primary-$SUFFIX"
VOL_REPLICA="rout-ha-replica-$SUFFIX"
VOL_RESTORE="rout-ha-restore-$SUFFIX"
VOL_WRONG="rout-ha-wrong-$SUFFIX"
VOL_REPO="rout-ha-repo-$SUFFIX"
WORK="$(mktemp -d)"
TLS="$WORK/tls"
mkdir -p "$TLS"
chmod 755 "$TLS"

# Throwaway CI material, generated here, never printed.
POSTGRES_PASSWORD="$(openssl rand -hex 24)"
PGBACKREST_REPO1_CIPHER_PASS="$(openssl rand -hex 32)"
export POSTGRES_PASSWORD PGBACKREST_REPO1_CIPHER_PASS

log() { echo "ok $*"; }
fail() { echo "FAIL $*" >&2; on_error; exit 1; }

cleanup() {
  docker rm -f "$PRIMARY" "$REPLICA" "$RESTORE" >/dev/null 2>&1 || true
  docker volume rm "$VOL_PRIMARY" "$VOL_REPLICA" "$VOL_RESTORE" \
    "$VOL_WRONG" "$VOL_REPO" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  sudo rm -rf "$WORK" 2>/dev/null || rm -rf "$WORK" 2>/dev/null || true
}
on_error() {
  echo "--- spool + archiver ---" >&2
  docker exec "$PRIMARY" sh -c 'find /var/spool/pgbackrest -type f 2>/dev/null; ls -la /var/log/pgbackrest/ 2>/dev/null; tail -n 30 /var/log/pgbackrest/*archive-push* 2>/dev/null' >&2 2>&1 || true
  docker exec "$PRIMARY" psql -U postgres -d rout -Atc "select archived_count, last_archived_wal, failed_count, last_failed_wal from pg_stat_archiver" >&2 2>&1 || true
  echo "--- primary logs ---" >&2
  docker logs --tail 50 "$PRIMARY" >&2 2>&1 || true
  echo "--- replica logs ---" >&2
  docker logs --tail 50 "$REPLICA" >&2 2>&1 || true
  echo "--- restore logs ---" >&2
  docker logs --tail 50 "$RESTORE" >&2 2>&1 || true
}
trap cleanup EXIT
trap on_error ERR

# ---------- image ----------
docker build -q -f "$HA_DIR/ci/Dockerfile" -t "$IMAGE" "$HA_DIR/ci" >/dev/null
PGBACKREST_VERSION="$(docker run --rm "$IMAGE" pgbackrest version | awk '{print $2}')"
echo "pgbackrest_version=$PGBACKREST_VERSION"
awk -v v="$PGBACKREST_VERSION" 'BEGIN {
  split(v, a, ".");
  if (a[1] < 2 || (a[1] == 2 && a[2] < 55)) exit 1;
}' || fail "pgBackRest $PGBACKREST_VERSION < 2.55 (geen PostgreSQL 18-support)"
PG_UID="$(docker run --rm "$IMAGE" id -u postgres)"
log "image_built pgbackrest=$PGBACKREST_VERSION postgres_uid=$PG_UID"

# ---------- throwaway internal CA + certificates ----------
cd "$TLS"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout ca.key -out ca.crt -days 2 -subj "/CN=rout-internal-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout wrong-ca.key -out wrong-ca.crt -days 2 -subj "/CN=wrong-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

make_server() {
  local name="$1"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$name.key" -out "$name.csr" -subj "/CN=$name" 2>/dev/null
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key \
    -CAcreateserial -out "$name.crt" -days 2 \
    -extfile <(printf "subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" "$name") 2>/dev/null
  rm -f "$name.csr"
}
make_client() {
  local role="$1" ca="${2:-ca}" out="${3:-client-$1}"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$out.key" -out "$out.csr" -subj "/CN=$role" 2>/dev/null
  openssl x509 -req -in "$out.csr" -CA "$ca.crt" -CAkey "$ca.key" \
    -CAcreateserial -out "$out.crt" -days 2 \
    -extfile <(printf "extendedKeyUsage=clientAuth\n") 2>/dev/null
  rm -f "$out.csr"
}
make_server pg-primary
make_server pg-replica
make_server pg-restore
for role in replicator rout_migrator rout_admin rout_runtime_app rout_runtime_system; do
  make_client "$role"
done
make_client rout_migrator wrong-ca client-wrong-ca

cat > pg_hba.conf <<'HBA'
local all postgres trust
hostssl rout rout_migrator 0.0.0.0/0 cert clientcert=verify-full
hostssl rout rout_admin 0.0.0.0/0 cert clientcert=verify-full
hostssl rout rout_runtime_app 0.0.0.0/0 cert clientcert=verify-full
hostssl rout rout_runtime_system 0.0.0.0/0 cert clientcert=verify-full
hostssl replication replicator 0.0.0.0/0 cert clientcert=verify-full
hostssl all all 0.0.0.0/0 reject
host all all 0.0.0.0/0 reject
HBA
chmod 644 ./*.crt pg_hba.conf
chmod 600 ./*.key
if [ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1; then
  sudo chown -R "$PG_UID:$PG_UID" "$TLS"
  sudo chmod 755 "$TLS"
fi
log "throwaway_ca_and_certs"

cat > "$WORK/pgbackrest.conf" <<'CONF'
[global]
repo1-path=/repo
repo1-cipher-type=aes-256-cbc
archive-async=y
spool-path=/var/spool/pgbackrest
compress-type=zst
process-max=2
log-level-console=info
start-fast=y
delta=y
checksum-page=y

[rout]
pg1-path=/var/lib/postgresql/data
pg1-socket-path=/var/run/postgresql
pg1-user=postgres
CONF
chmod 644 "$WORK/pgbackrest.conf"

cat > "$WORK/replica-auto.conf" <<'CONF'
primary_conninfo = 'host=pg-primary port=5432 user=replicator application_name=rout_data_2 sslmode=verify-full sslrootcert=/run/tls/ca.crt sslcert=/run/tls/client-replicator.crt sslkey=/run/tls/client-replicator.key'
primary_slot_name = 'rout_data_2'
CONF
chmod 644 "$WORK/replica-auto.conf"

# ---------- helpers ----------
docker network create "$NET" >/dev/null

init_volume() {
  docker volume create "$1" >/dev/null
  docker run --rm -v "$1:/data" "$IMAGE" \
    sh -c 'chown postgres:postgres /data && chmod 700 /data'
}

# start_pg <container> <volume> <cert-name> <archive_mode>
start_pg() {
  local name="$1" vol="$2" cert="$3" archive="$4"
  docker run -d --name "$name" --network "$NET" \
    --network-alias "${name%-$SUFFIX}" \
    -e PGDATA=/var/lib/postgresql/data \
    -e POSTGRES_DB=rout \
    -e POSTGRES_PASSWORD \
    -e PGBACKREST_REPO1_CIPHER_PASS \
    -v "$vol:/var/lib/postgresql/data" \
    -v "$VOL_REPO:/repo" \
    -v "$TLS:/run/tls:ro" \
    -v "$WORK/pgbackrest.conf:/etc/pgbackrest/pgbackrest.conf:ro" \
    -v "$HA_DIR:/ha:ro" \
    "$IMAGE" postgres \
    -c ssl=on \
    -c "ssl_cert_file=/run/tls/$cert.crt" \
    -c "ssl_key_file=/run/tls/$cert.key" \
    -c ssl_ca_file=/run/tls/ca.crt \
    -c ssl_min_protocol_version=TLSv1.3 \
    -c hba_file=/run/tls/pg_hba.conf \
    -c wal_level=logical \
    -c "archive_mode=$archive" \
    -c "archive_command=pgbackrest --stanza=rout archive-push %p" \
    -c archive_timeout=60 \
    -c synchronous_commit=remote_apply \
    -c max_standby_streaming_delay=0 \
    -c hot_standby_feedback=off \
    -c max_wal_senders=10 \
    -c max_replication_slots=10 \
    -c wal_keep_size=256MB \
    -c hot_standby=on \
    -c password_encryption=scram-sha-256 >/dev/null
}

wait_ready() {
  local name="$1"
  for _ in $(seq 1 60); do
    if docker exec "$name" pg_isready -U postgres -d rout >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  docker logs --tail 50 "$name" >&2 || true
  fail "$name niet ready"
}

psql_local() {
  local name="$1"; shift
  docker exec -i "$name" psql -U postgres -d rout -v ON_ERROR_STOP=1 "$@"
}
scalar() {
  local name="$1" sql="$2"
  psql_local "$name" -Atc "$sql" | tail -n 1
}
poll_scalar() {
  local name="$1" sql="$2" want="$3" label="$4" got=""
  for _ in $(seq 1 45); do
    got="$(scalar "$name" "$sql" 2>/dev/null || true)"
    [ "$got" = "$want" ] && { log "$label"; return 0; }
    sleep 2
  done
  fail "$label: verwacht '$want', kreeg '$got'"
}

# expect_commit_blocks <container> <payload> <label>
# Runs an insert whose commit ack must block in SyncRep wait
# because no synchronous standby can apply it, proves from
# pg_stat_activity that the backend is really waiting
# (wait_event=SyncRep) and still running seconds later, then
# cancels the wait. Cancelling a synchronous-commit wait does not
# abort the transaction: PostgreSQL warns it has already committed
# locally but might not have been replicated, psql exits 0 and the
# row is present locally exactly once. That is the strict contract
# precisely: the ack is withheld, the outcome is uncertain to the
# client, and nothing acknowledged is ever lost. statement_timeout
# does not bound a synchronous-commit wait, so the probe must not
# rely on it. Non-strict degradation would ack immediately and
# this helper would fail.
expect_commit_blocks() {
  local name="$1" payload="$2" label="$3"
  local exit_file="$WORK/block-probe-$payload.exit"
  rm -f "$exit_file"
  ( psql_local "$name" -c "insert into ha_probe.tenant_data (tenant_id, payload)
        values ('tenant-a', '$payload')" >/dev/null 2>&1 </dev/null
    echo $? > "$exit_file" ) &
  local probe_pid=$!
  local wait_event="" i
  for i in $(seq 1 30); do
    wait_event="$(scalar "$name" "select coalesce(wait_event,'') from pg_stat_activity where query like '%$payload%' and pid <> pg_backend_pid() and state='active'" 2>/dev/null || true)"
    [ "$wait_event" = "SyncRep" ] && break
    [ -f "$exit_file" ] && break
    sleep 1
  done
  if [ "$wait_event" != "SyncRep" ]; then
    kill "$probe_pid" 2>/dev/null || true
    fail "$label: backend wacht niet in SyncRep (wait_event='$wait_event')"
  fi
  sleep 3
  if [ -f "$exit_file" ]; then
    fail "$label: commit eindigde zonder synchrone standby (async-degradatie)"
  fi
  [ "$(scalar "$name" "select pg_cancel_backend(pid) from pg_stat_activity where query like '%$payload%' and pid <> pg_backend_pid()")" = "t" ] \
    || fail "$label: pg_cancel_backend faalde"
  wait "$probe_pid" 2>/dev/null || true
  [ -f "$exit_file" ] && [ "$(cat "$exit_file")" = "0" ] \
    || fail "$label: cancel van SyncRep-wait gaf geen lokale commit"
  [ "$(scalar "$name" "select count(*) from ha_probe.tenant_data where payload='$payload'")" = "1" ] \
    || fail "$label: lokaal gecommitte probe ontbreekt of is dubbel"
  log "$label"
}

# mTLS connection from inside the primary container (server SAN covers
# pg-primary, localhost and 127.0.0.1).
mtls() {
  local user="$1" cert="$2"; shift 2
  docker exec "$PRIMARY" psql -v ON_ERROR_STOP=1 -qAt \
    "host=pg-primary port=5432 dbname=rout user=$user sslmode=verify-full sslrootcert=/run/tls/ca.crt sslcert=/run/tls/$cert.crt sslkey=/run/tls/$cert.key" \
    "$@"
}
expect_conn_fail() {
  local label="$1" conninfo="$2"
  if docker exec "$PRIMARY" psql -v ON_ERROR_STOP=1 -qAt "$conninfo" \
       -c "select 1" >/dev/null 2>&1; then
    fail "mtls_negatief_$label: verbinding had geweigerd moeten worden"
  fi
  log "mtls_negatief_$label"
}

# ---------- primary ----------
init_volume "$VOL_PRIMARY"
init_volume "$VOL_REPO"
start_pg "$PRIMARY" "$VOL_PRIMARY" pg-primary on
wait_ready "$PRIMARY"
VERSION="$(scalar "$PRIMARY" "select current_setting('server_version')")"
case "$VERSION" in 18.*) ;; *) fail "geen PostgreSQL 18: $VERSION" ;; esac
[ "$(scalar "$PRIMARY" "show data_checksums")" = "on" ] \
  || fail "data_checksums staat uit"
log "primary_up version=$VERSION data_checksums=on"

psql_local "$PRIMARY" -f /ha/postgres/roles.sql >/dev/null
log "roles_sql"
psql_local "$PRIMARY" \
  -c "select set_config('rout.ha_probe_allow','1',false)" \
  -f /ha/postgres/synthetic.sql >/dev/null
log "synthetic_data"
psql_local "$PRIMARY" \
  -c "select set_config('rout.ha_probe_allow','1',false)" \
  -f /ha/postgres/probes.sql >/dev/null
log "role_probes_deny_by_default"

# ---------- mTLS positive / negative ----------
[ "$(mtls rout_migrator client-rout_migrator -c 'select current_user' | tail -n1)" = "rout_migrator" ] \
  || fail "mtls migrator current_user"
mtls rout_migrator client-rout_migrator \
  -c "create table ha_probe.mtls_ddl (x int)" \
  -c "drop table ha_probe.mtls_ddl" >/dev/null
log "mtls_migrator_ddl"
[ "$(mtls rout_admin client-rout_admin -c 'select count(*) from ha_probe.audit_chain' | tail -n1)" = "3" ] \
  || fail "mtls admin audit count"
log "mtls_admin_read"
[ "$(mtls rout_runtime_app client-rout_runtime_app -c 'set role rout_app' -c 'select count(*) from ha_probe.tenant_data' | tail -n1)" = "0" ] \
  || fail "mtls app RLS zonder context moet 0 rijen geven"
log "mtls_app_rls_no_context_zero_rows"
if mtls rout_runtime_app client-rout_runtime_app \
     -c 'set role rout_app' -c 'set role rout_system' >/dev/null 2>&1; then
  fail "zijwaarts SET ROLE rout_app -> rout_system had moeten falen"
fi
log "sideways_set_role_refused"
if mtls rout_runtime_system client-rout_runtime_system \
     -c 'set role rout_system' \
     -c 'select count(*) from ha_probe.tenant_data' >/dev/null 2>&1; then
  fail "rout_system directe tabeltoegang had moeten falen"
fi
log "system_no_direct_table_access"

expect_conn_fail "geen_clientcert" \
  "host=pg-primary port=5432 dbname=rout user=rout_migrator sslmode=verify-full sslrootcert=/run/tls/ca.crt"
expect_conn_fail "foute_ca" \
  "host=pg-primary port=5432 dbname=rout user=rout_migrator sslmode=verify-full sslrootcert=/run/tls/ca.crt sslcert=/run/tls/client-wrong-ca.crt sslkey=/run/tls/client-wrong-ca.key"
expect_conn_fail "cn_mismatch" \
  "host=pg-primary port=5432 dbname=rout user=rout_migrator sslmode=verify-full sslrootcert=/run/tls/ca.crt sslcert=/run/tls/client-rout_admin.crt sslkey=/run/tls/client-rout_admin.key"
expect_conn_fail "foute_servername" \
  "hostaddr=127.0.0.1 host=wrong.internal port=5432 dbname=rout user=rout_migrator sslmode=verify-full sslrootcert=/run/tls/ca.crt sslcert=/run/tls/client-rout_migrator.crt sslkey=/run/tls/client-rout_migrator.key"
expect_conn_fail "plaintext" \
  "host=pg-primary port=5432 dbname=rout user=rout_migrator sslmode=disable"

# ---------- pgBackRest stanza + full backup ----------
docker exec -u postgres "$PRIMARY" pgbackrest --stanza=rout stanza-create >/dev/null
docker exec -u postgres "$PRIMARY" pgbackrest --stanza=rout check >/dev/null
docker exec -u postgres "$PRIMARY" pgbackrest --stanza=rout --type=full backup >/dev/null
log "pgbackrest_stanza_full_backup"

# ---------- before / target / after ----------
psql_local "$PRIMARY" -c "
  set role rout_migrator;
  insert into ha_probe.tenant_data (tenant_id, payload)
    values ('tenant-a', 'before-target');
  insert into ha_probe.audit_chain (prev_hash, payload, hash)
    select hash, 'event-4',
           encode(sha256(convert_to(hash || 'event-4', 'UTF8')), 'hex')
    from ha_probe.audit_chain order by id desc limit 1;" >/dev/null
sleep 2
TARGET_TIME="$(scalar "$PRIMARY" "select clock_timestamp()")"
sleep 2
psql_local "$PRIMARY" -c "
  set role rout_migrator;
  insert into ha_probe.tenant_data (tenant_id, payload)
    values ('tenant-a', 'after-target');
  insert into ha_probe.audit_chain (prev_hash, payload, hash)
    select hash, 'event-5',
           encode(sha256(convert_to(hash || 'event-5', 'UTF8')), 'hex')
    from ha_probe.audit_chain order by id desc limit 1;" >/dev/null
psql_local "$PRIMARY" -Atc "select pg_switch_wal()" >/dev/null
docker exec -u postgres "$PRIMARY" pgbackrest --stanza=rout check >/dev/null
# Async archiving: wait until the spool drains into the repository.
SPOOL="?"
for _ in $(seq 1 45); do
  SPOOL="$(docker exec "$PRIMARY" sh -c 'find /var/spool/pgbackrest -name "*.ready" 2>/dev/null | wc -l' | tr -d ' ')"
  ERRORS="$(docker exec "$PRIMARY" sh -c 'find /var/spool/pgbackrest -name "*.error" 2>/dev/null | wc -l' | tr -d ' ')"
  [ "$ERRORS" != "0" ] && fail "pgbackrest async archive-push heeft error-bestanden in spool"
  [ "$SPOOL" = "0" ] && break
  sleep 2
done
[ "${SPOOL:-1}" = "0" ] || fail "pgbackrest spool loopt niet leeg (ready=$SPOOL)"
log "wal_archived target_time_captured"

# Repository must not contain plaintext synthetic data (encrypted +
# compressed). grep over the raw repo volume.
if docker run --rm -v "$VOL_REPO:/repo" "$IMAGE" \
     sh -c 'grep -r -a -q "synthetic-a-1" /repo'; then
  fail "synthetische marker in plaintext in pgbackrest-repo gevonden"
fi
log "repo_no_plaintext_marker"

# ---------- synchronous replica ----------
init_volume "$VOL_REPLICA"
docker run --rm --network "$NET" --user postgres \
  -e PGSSLMODE=verify-full \
  -e PGSSLROOTCERT=/run/tls/ca.crt \
  -e PGSSLCERT=/run/tls/client-replicator.crt \
  -e PGSSLKEY=/run/tls/client-replicator.key \
  -e PGAPPNAME=rout_data_2 \
  -v "$VOL_REPLICA:/var/lib/postgresql/data" \
  -v "$TLS:/run/tls:ro" \
  "$IMAGE" pg_basebackup -h pg-primary -p 5432 -U replicator \
    -D /var/lib/postgresql/data -R -X stream \
    -C -S rout_data_2 --checkpoint=fast >/dev/null
docker run --rm -v "$VOL_REPLICA:/data" -v "$WORK:/work:ro" "$IMAGE" \
  sh -c 'cat /work/replica-auto.conf >> /data/postgresql.auto.conf
         chown postgres:postgres /data/postgresql.auto.conf
         chmod 600 /data/postgresql.auto.conf'
start_pg "$REPLICA" "$VOL_REPLICA" pg-replica on
wait_ready "$REPLICA"
poll_scalar "$REPLICA" "select pg_is_in_recovery()" "t" "replica_in_recovery"
poll_scalar "$PRIMARY" \
  "select count(*) from pg_stat_replication where application_name='rout_data_2'" \
  "1" "replica_streaming"

# Application name uses an underscore: hyphenated names need quoting
# in synchronous_standby_names and Patroni's rendering of that is a
# staging check. Patroni strict mode manages
# synchronous_standby_names dynamically and never clears it when the
# standby disappears; here the same PostgreSQL mechanism is switched
# on once the replica streams and then deliberately retained while
# the replica is stopped, exactly the state
# synchronous_mode=true + synchronous_mode_strict=true maintains.
# ALTER SYSTEM cannot run inside a transaction block, so it gets its
# own -c (a multi-statement -c is one implicit transaction).
psql_local "$PRIMARY" -c "alter system set synchronous_standby_names = 'FIRST 1 (rout_data_2)'" >/dev/null
psql_local "$PRIMARY" -Atc "select pg_reload_conf()" >/dev/null
poll_scalar "$PRIMARY" \
  "select sync_state from pg_stat_replication where application_name='rout_data_2'" \
  "sync" "synchronous_standby_sync_state"

[ "$(scalar "$PRIMARY" "show synchronous_commit")" = "remote_apply" ] \
  || fail "synchronous_commit is geen remote_apply"
[ "$(scalar "$PRIMARY" "show synchronous_standby_names")" = "FIRST 1 (rout_data_2)" ] \
  || fail "synchronous_standby_names wijkt af van strict contract"
[ "$(scalar "$PRIMARY" "show max_standby_streaming_delay")" = "0" ] \
  || fail "max_standby_streaming_delay is geen 0"
log "strict_remote_apply_configured"

# One transaction carrying tenant + audit rows, like an
# identity/session/audit write. remote_apply means the commit ack
# already implies apply on the standby, so visibility is asserted
# immediately, without polling: a poll would also pass under async.
psql_local "$PRIMARY" -c "
  set role rout_migrator;
  insert into ha_probe.tenant_data (tenant_id, payload)
    values ('tenant-a', 'sync-probe');
  insert into ha_probe.audit_chain (prev_hash, payload, hash)
    select hash, 'event-6',
           encode(sha256(convert_to(hash || 'event-6', 'UTF8')), 'hex')
    from ha_probe.audit_chain order by id desc limit 1;" >/dev/null
[ "$(scalar "$REPLICA" "select count(*) from ha_probe.tenant_data where payload='sync-probe'")" = "1" ] \
  || fail "sync-probe niet direct zichtbaar op replica (geen remote_apply)"
[ "$(scalar "$REPLICA" "select count(*) from ha_probe.audit_chain where payload='event-6'")" = "1" ] \
  || fail "audit event-6 niet direct zichtbaar op replica (geen remote_apply)"
log "sync_row_visible_on_replica"

# Strict probe: with the synchronous standby gone, the commit ack
# must block in SyncRep wait instead of acking an async write.
docker stop "$REPLICA" >/dev/null
expect_commit_blocks "$PRIMARY" "strict-blocked-probe" \
  "strict_blocked_without_sync_standby"

# Standby returns: streaming resyncs to sync state and commits flow
# again, still remote_apply-visible immediately.
docker start "$REPLICA" >/dev/null
wait_ready "$REPLICA"
poll_scalar "$PRIMARY" \
  "select sync_state from pg_stat_replication where application_name='rout_data_2'" \
  "sync" "strict_standby_resynced"
psql_local "$PRIMARY" -c "
  insert into ha_probe.tenant_data (tenant_id, payload)
    values ('tenant-a', 'strict-recovered-probe');" >/dev/null
[ "$(scalar "$REPLICA" "select count(*) from ha_probe.tenant_data where payload='strict-recovered-probe'")" = "1" ] \
  || fail "strict-recovered-probe niet direct zichtbaar op replica"
poll_scalar "$REPLICA" \
  "select count(*) from ha_probe.tenant_data where payload='strict-blocked-probe'" \
  "1" "strict_blocked_row_replicated_after_return"
log "strict_recovers_with_sync_standby"

# ---------- PITR: wrong passphrase must fail ----------
init_volume "$VOL_WRONG"
if docker run --rm --user postgres --network "$NET" \
     -e PGBACKREST_REPO1_CIPHER_PASS=wrong-throwaway-passphrase \
     -v "$VOL_WRONG:/var/lib/postgresql/data" \
     -v "$VOL_REPO:/repo" \
     -v "$TLS:/run/tls:ro" \
     -v "$WORK/pgbackrest.conf:/etc/pgbackrest/pgbackrest.conf:ro" \
     "$IMAGE" pgbackrest --stanza=rout --type=time \
       --target="$TARGET_TIME" --target-action=promote restore \
       >/dev/null 2>&1; then
  fail "restore met foute passphrase had moeten falen"
fi
log "pitr_wrong_passphrase_refused"

# ---------- PITR: restore to target ----------
init_volume "$VOL_RESTORE"
docker run --rm --user postgres --network "$NET" \
  -e PGBACKREST_REPO1_CIPHER_PASS \
  -v "$VOL_RESTORE:/var/lib/postgresql/data" \
  -v "$VOL_REPO:/repo" \
  -v "$TLS:/run/tls:ro" \
  -v "$WORK/pgbackrest.conf:/etc/pgbackrest/pgbackrest.conf:ro" \
  "$IMAGE" pgbackrest --stanza=rout --type=time \
    --target="$TARGET_TIME" --target-action=promote restore >/dev/null
log "pitr_restore_done"
start_pg "$RESTORE" "$VOL_RESTORE" pg-restore off
wait_ready "$RESTORE"
poll_scalar "$RESTORE" "select pg_is_in_recovery()" "f" "pitr_promoted_at_target"
psql_local "$RESTORE" \
  -c "select set_config('rout.ha_probe_allow','1',false)" \
  -f /ha/postgres/verify-restored.sql >/dev/null
log "pitr_verify_rows_hash_rls_roles"

# ---------- promotion after primary loss ----------
docker stop "$PRIMARY" >/dev/null
psql_local "$REPLICA" -Atc "select pg_promote()" >/dev/null
poll_scalar "$REPLICA" "select pg_is_in_recovery()" "f" "replica_promoted"
[ "$(scalar "$REPLICA" "select count(*) from ha_probe.tenant_data where payload in ('sync-probe','after-target','strict-recovered-probe')")" = "3" ] \
  || fail "gepromoveerde replica mist sync/after/strict rijen"
[ "$(scalar "$REPLICA" "select count(*) from ha_probe.audit_chain where payload='event-6'")" = "1" ] \
  || fail "gepromoveerde replica mist audit event-6"
log "promoted_replica_has_all_acked_rows"

# Fencing state after failover under strict mode: the promoted
# primary still requires its peer as synchronous standby (Patroni
# keeps the name; the old primary must be fenced and rejoined via
# pg_rewind before writes flow). Simulate that retained name here:
# commits block instead of running single-node async.
psql_local "$REPLICA" -c "alter system set synchronous_standby_names = 'FIRST 1 (rout_data_1)'" >/dev/null
psql_local "$REPLICA" -Atc "select pg_reload_conf()" >/dev/null
expect_commit_blocks "$REPLICA" "promoted-blocked-probe" \
  "promoted_primary_blocks_without_peer"

# Clearing the name here only simulates the reviewed operator step
# after the old primary is fenced and rejoined (or explicitly
# accepted as gone); production never does this automatically. It
# proves the promoted node itself is writable once reconfigured.
psql_local "$REPLICA" -c "alter system set synchronous_standby_names = ''" >/dev/null
psql_local "$REPLICA" -Atc "select pg_reload_conf()" >/dev/null
psql_local "$REPLICA" -c "
  insert into ha_probe.tenant_data (tenant_id, payload)
    values ('tenant-a', 'promoted-write');" >/dev/null
log "promoted_replica_accepts_writes"

echo "ha_pitr_ok"
