#!/usr/bin/env bash
# Chaos: PostgreSQL primary kill under strict synchronous replication.
#
# Ephemeral containers in CI only; synthetic data, trust auth inside a
# throwaway docker network, no production target. Proves at PostgreSQL
# level what gate G9 (infra/postgres-ha, PR #102 strict sync) promises:
#   1. synchronous_commit=remote_apply + a named synchronous standby:
#      every acknowledged commit is applied on the replica;
#   2. SIGKILL the primary (no shutdown, no checkpoint): promotion of
#      the replica loses zero acknowledged rows (RPO=0);
#   3. writes resume on the promoted node, the killed node rejoins by
#      re-clone, synchronous replication is re-established and a new
#      acknowledged write again waits for remote apply.
# The promote/rejoin steps are scripted here as the Patroni stand-in;
# Patroni/etcd orchestration itself remains the staging gate (see
# README.md in this directory).
set -eEuo pipefail
umask 077

SUFFIX="$$-$RANDOM"
NET="rout-chaos-$SUFFIX"
PRIMARY="chaos-pg-primary-$SUFFIX"
REPLICA="chaos-pg-replica-$SUFFIX"
VOL_PRIMARY="rout-chaos-primary-$SUFFIX"
VOL_REPLICA="rout-chaos-replica-$SUFFIX"
IMAGE="postgres:18.1@sha256:1090bc3a8ccfb0b55f78a494d76f8d603434f7e4553543d6e807bc7bd6bbd17f"
ROWS=100

log() { echo "ok $*"; }
fail() { echo "FAIL $*" >&2; exit 1; }
cleanup() {
  docker rm -f "$PRIMARY" "$REPLICA" >/dev/null 2>&1 || true
  docker volume rm "$VOL_PRIMARY" "$VOL_REPLICA" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'docker logs --tail 30 "$PRIMARY" >&2 2>&1 || true; docker logs --tail 30 "$REPLICA" >&2 2>&1 || true' ERR

psql_primary() { docker exec "$PRIMARY" psql -U postgres -d rout -v ON_ERROR_STOP=1 -Atc "$1"; }
psql_replica() { docker exec "$REPLICA" psql -U postgres -d rout -v ON_ERROR_STOP=1 -Atc "$1"; }

wait_ready() { # container
  for _ in $(seq 1 60); do
    if docker exec "$1" pg_isready -U postgres -d rout >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "$1 never became ready"
}

wait_sql() { # description, command...
  local desc="$1"; shift
  for _ in $(seq 1 60); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "timeout: $desc"
}

docker network create "$NET" >/dev/null
docker volume create "$VOL_PRIMARY" >/dev/null
docker volume create "$VOL_REPLICA" >/dev/null

# ---------- primary: strict sync, remote_apply ----------
docker run -d --name "$PRIMARY" --network "$NET" --network-alias primary \
  -e POSTGRES_PASSWORD=chaos-ci-only -e POSTGRES_DB=rout -e PGDATA=/var/lib/postgresql/data \
  -e POSTGRES_HOST_AUTH_METHOD=trust \
  -v "$VOL_PRIMARY:/var/lib/postgresql/data" \
  "$IMAGE" postgres \
    -c wal_level=replica -c max_wal_senders=10 -c hot_standby=on >/dev/null
wait_ready "$PRIMARY"
psql_primary "create table chaos_acked (id int primary key, note text not null)" >/dev/null
# The image entrypoint's trust line covers host connections, not the
# replication pseudo-database; allow it inside this throwaway network.
docker exec "$PRIMARY" sh -c \
  'echo "host replication all all trust" >> /var/lib/postgresql/data/pg_hba.conf'
psql_primary "select pg_reload_conf()" >/dev/null
log primary_up

# ---------- replica: base backup + streaming ----------
docker run --rm --network "$NET" \
  -v "$VOL_REPLICA:/var/lib/postgresql/data" \
  --entrypoint sh "$IMAGE" -c \
  "chown -R postgres:postgres /var/lib/postgresql/data && \
   su postgres -c 'pg_basebackup -h primary -U postgres -D /var/lib/postgresql/data -R -X stream'" >/dev/null
docker run -d --name "$REPLICA" --network "$NET" --network-alias replica \
  -e POSTGRES_PASSWORD=chaos-ci-only -e POSTGRES_DB=rout -e PGDATA=/var/lib/postgresql/data \
  -v "$VOL_REPLICA:/var/lib/postgresql/data" \
  "$IMAGE" postgres \
    -c "primary_conninfo=host=primary user=postgres application_name=chaos_replica" \
    -c hot_standby=on >/dev/null
wait_ready "$REPLICA"
# Replica streaming, then arm strict sync (see primary start note).
wait_sql "replica streaming" bash -c \
  "docker exec $PRIMARY psql -U postgres -d rout -Atc \"select 1 from pg_stat_replication where application_name='chaos_replica' and state='streaming'\" | grep -qx 1"
psql_primary "alter system set synchronous_standby_names = 'chaos_replica'" >/dev/null
psql_primary "alter system set synchronous_commit = 'remote_apply'" >/dev/null
psql_primary "select pg_reload_conf()" >/dev/null
wait_sql "sync standby" bash -c \
  "docker exec $PRIMARY psql -U postgres -d rout -Atc \"select 1 from pg_stat_replication where application_name='chaos_replica' and sync_state='sync'\" | grep -qx 1"
log sync_standby_registered

# ---------- acknowledged writes (each commit waits for remote apply) ----------
for i in $(seq 1 "$ROWS"); do
  psql_primary "insert into chaos_acked values ($i, 'acked-$i')" >/dev/null
done
# remote_apply: visible on the replica immediately, no polling.
[ "$(psql_replica "select count(*) from chaos_acked")" = "$ROWS" ] \
  || fail "replica does not hold all acked rows before kill"
log acked_rows_applied_on_replica rows=$ROWS

# ---------- chaos: SIGKILL the primary ----------
docker kill --signal=KILL "$PRIMARY" >/dev/null
log primary_killed_sigkill

# ---------- automatic failover (Patroni stand-in: promote) ----------
docker exec -u postgres "$REPLICA" pg_ctl promote -D /var/lib/postgresql/data >/dev/null
wait_sql "promotion" bash -c \
  "docker exec $REPLICA psql -U postgres -d rout -Atc 'select pg_is_in_recovery()' | grep -qx f"
count="$(psql_replica "select count(*) from chaos_acked")"
max_id="$(psql_replica "select max(id) from chaos_acked")"
[ "$count" = "$ROWS" ] && [ "$max_id" = "$ROWS" ] \
  || fail "RPO violated: count=$count max=$max_id expected $ROWS"
log rpo_zero_after_promotion rows=$count

# Writes resume on the promoted node. Its synchronous_standby_names was
# inherited empty (replica config), so this first write is local-only —
# exactly the window strict mode closes once the peer rejoins below.
psql_replica "insert into chaos_acked values (1000, 'post-failover')" >/dev/null
log writes_resumed_on_promoted

# ---------- rejoin: re-clone the killed node as the new replica ----------
docker rm -f "$PRIMARY" >/dev/null
docker volume rm "$VOL_PRIMARY" >/dev/null
docker volume create "$VOL_PRIMARY" >/dev/null
docker run --rm --network "$NET" \
  -v "$VOL_PRIMARY:/var/lib/postgresql/data" \
  --entrypoint sh "$IMAGE" -c \
  "chown -R postgres:postgres /var/lib/postgresql/data && \
   su postgres -c 'pg_basebackup -h replica -U postgres -D /var/lib/postgresql/data -R -X stream'" >/dev/null
docker run -d --name "$PRIMARY" --network "$NET" --network-alias primary \
  -e POSTGRES_PASSWORD=chaos-ci-only -e POSTGRES_DB=rout -e PGDATA=/var/lib/postgresql/data \
  -v "$VOL_PRIMARY:/var/lib/postgresql/data" \
  "$IMAGE" postgres \
    -c "primary_conninfo=host=replica user=postgres application_name=chaos_replica" \
    -c hot_standby=on >/dev/null
wait_ready "$PRIMARY"

# Re-arm strict sync on the promoted node and prove an acked write
# again waits for remote apply on the rejoined peer.
psql_replica "alter system set synchronous_standby_names = 'chaos_replica'" >/dev/null
psql_replica "alter system set synchronous_commit = 'remote_apply'" >/dev/null
psql_replica "select pg_reload_conf()" >/dev/null
wait_sql "sync standby after rejoin" bash -c \
  "docker exec $REPLICA psql -U postgres -d rout -Atc \"select 1 from pg_stat_replication where application_name='chaos_replica' and sync_state='sync'\" | grep -qx 1"
psql_replica "insert into chaos_acked values (1001, 'acked-after-rejoin')" >/dev/null
[ "$(psql_primary "select count(*) from chaos_acked where id = 1001")" = "1" ] \
  || fail "post-rejoin acked row not applied on rejoined peer"
log strict_sync_reestablished

echo "CHAOS_PG_KILL_PASS rpo=0 rows=$ROWS failover=promote rejoin=reclone"
