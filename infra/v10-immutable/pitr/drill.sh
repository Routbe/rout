#!/usr/bin/env bash
# ROUT v10 three-domain PITR restore drill (identity/public/audit).
#
# Proves, on synthetic data in one ephemeral container with three
# separate PostgreSQL clusters (one per DB domain, separate WAL
# archives, separate base backups):
#   1. Point-in-time restore of all three domains to one aligned
#      target time: the T1 cross-domain marker is present in all
#      three, the T2 "bad" writes are absent in all three.
#   2. Cross-domain consistency after restore: every public
#      verified_ref still exists in identity (no dangling refs),
#      and the audit hash chain re-verifies end to end.
#   3. Fail-closed negatives: a truncated WAL archive does not
#      silently promote before the target, and another domain's WAL
#      is refused (system-identifier mismatch).
#   4. Measured restore duration (RTO evidence, printed).
#
# This proves the PostgreSQL PITR mechanism and the alignment
# procedure. It does NOT prove production backup custody, object
# storage, encryption at rest, or the pull-based transport from the
# zero-outbound DB nodes (see README.md in this directory): those
# are staging gates. pgBackRest encrypted backup is proven
# separately by infra/postgres-ha; this drill deliberately uses
# native WAL archiving so the domain-alignment logic is what is
# under test, not a backup tool.
set -euo pipefail

IMAGE="postgres:18.1@sha256:2ccc3d98b960df5ed1ee2d32d3d5338a3c688cf899c0e951ce6d45fb07395abc"
DOMAINS=(identity public audit)

if [ "${1:-}" != "inner" ]; then
  # Outer: run the inner half in the pinned image, no network.
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  exec docker run --rm --network none \
    -v "$here/drill.sh:/drill.sh:ro" \
    --entrypoint bash "$IMAGE" /drill.sh inner
fi

# ---------------- inner (inside container, root -> postgres) --------
export PATH="/usr/lib/postgresql/18/bin:$PATH"
WORK="$(mktemp -d /tmp/pitr-drill.XXXXXX)"
mkdir -p "$WORK"/{data,archive,backup,restore,logs}
chown -R postgres:postgres "$WORK"
chmod 700 "$WORK"

pg() { runuser -u postgres -- "$@"; }
psql_d() { # domain port sql
  pg psql -h 127.0.0.1 -p "$2" -U postgres -d postgres -v ON_ERROR_STOP=1 -Atc "$3"
}
port_of() { case "$1" in identity) echo 5541;; public) echo 5542;; audit) echo 5543;; esac; }
rport_of() { case "$1" in identity) echo 5641;; public) echo 5642;; audit) echo 5643;; esac; }

cleanup() {
  for d in "${DOMAINS[@]}"; do
    pg pg_ctl -D "$WORK/data/$d" -m immediate stop >/dev/null 2>&1 || true
    pg pg_ctl -D "$WORK/restore/$d" -m immediate stop >/dev/null 2>&1 || true
    pg pg_ctl -D "$WORK/restore/neg-$d" -m immediate stop >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT
fail() { echo "FAIL $*" >&2; for f in "$WORK"/logs/*; do echo "--- $f"; tail -20 "$f" >&2; done; exit 1; }
ok() { echo "ok $*"; }

# ---- init three clusters with WAL archiving -------------------------
for d in "${DOMAINS[@]}"; do
  mkdir -p "$WORK/archive/$d"
  pg initdb -D "$WORK/data/$d" -U postgres --auth=trust >/dev/null
  cat >> "$WORK/data/$d/postgresql.conf" <<EOF
port = $(port_of "$d")
listen_addresses = '127.0.0.1'
wal_level = replica
archive_mode = on
archive_command = 'test ! -f $WORK/archive/$d/%f && cp %p $WORK/archive/$d/%f'
max_wal_senders = 2
fsync = off
EOF
  chown -R postgres:postgres "$WORK"
  pg pg_ctl -D "$WORK/data/$d" -l "$WORK/logs/$d.log" -w start >/dev/null
done
ok "three clusters up (identity/public/audit)"

psql_d identity 5541 "CREATE TABLE accounts(id text PRIMARY KEY, handle text, verified boolean)"
psql_d public   5542 "CREATE TABLE profiles(handle text PRIMARY KEY, verified_ref text, verified_cached boolean)"
psql_d audit    5543 "CREATE TABLE events(seq int PRIMARY KEY, prev_hash text, hash text, payload text)"
ok "schemas created"

# ---- base backups (before T1, so restore must replay WAL) ----------
for d in "${DOMAINS[@]}"; do
  pg pg_basebackup -h 127.0.0.1 -p "$(port_of "$d")" -U postgres \
     -D "$WORK/backup/$d" -X stream >/dev/null
done
ok "base backups taken"

# ---- T1: aligned cross-domain marker --------------------------------
psql_d identity 5541 "INSERT INTO accounts VALUES ('acct-1','jona',true),('marker-1','marker',true)"
psql_d public   5542 "INSERT INTO profiles VALUES ('jona','acct-1',true),('marker','marker-1',true)"
psql_d audit    5543 "INSERT INTO events VALUES (1,'genesis',md5('genesis'||'account.created acct-1'),'account.created acct-1'),(2,md5('genesis'||'account.created acct-1'),md5(md5('genesis'||'account.created acct-1')||'marker-1'),'marker-1')"
for d in "${DOMAINS[@]}"; do psql_d "$d" "$(port_of "$d")" "SELECT pg_switch_wal()" >/dev/null; done
sleep 2
TARGET="$(date -u '+%Y-%m-%d %H:%M:%S+00')"
echo "recovery_target_time=$TARGET"
sleep 2

# ---- T2: bad writes that must NOT survive the restore ---------------
psql_d identity 5541 "INSERT INTO accounts VALUES ('bad-1','attacker',true); DELETE FROM accounts WHERE id='acct-1'"
psql_d public   5542 "INSERT INTO profiles VALUES ('attacker','bad-1',true); DELETE FROM profiles WHERE handle='jona'"
psql_d audit    5543 "INSERT INTO events VALUES (3,'forked',md5('forked'||'bad-1'),'bad-1')"
for d in "${DOMAINS[@]}"; do psql_d "$d" "$(port_of "$d")" "SELECT pg_switch_wal()" >/dev/null; done
sleep 2
# Archiver must have shipped everything before we restore from it.
for d in "${DOMAINS[@]}"; do
  n="$(psql_d "$d" "$(port_of "$d")" "SELECT archived_count FROM pg_stat_archiver")"
  [ "$n" -ge 2 ] || fail "$d archiver only shipped $n segments"
done
ok "T1 marker + T2 bad writes committed and archived"

# ---- restore all three domains to the aligned target ----------------
start_s="$(date +%s)"
for d in "${DOMAINS[@]}"; do
  cp -a "$WORK/backup/$d" "$WORK/restore/$d"
  rm -f "$WORK/restore/$d/postmaster.pid"
  cat >> "$WORK/restore/$d/postgresql.auto.conf" <<EOF
port = $(rport_of "$d")
listen_addresses = '127.0.0.1'
restore_command = 'cp $WORK/archive/$d/%f %p'
recovery_target_time = '$TARGET'
recovery_target_action = 'promote'
archive_mode = off
fsync = off
EOF
  pg touch "$WORK/restore/$d/recovery.signal"
  chown -R postgres:postgres "$WORK/restore/$d"
  pg pg_ctl -D "$WORK/restore/$d" -l "$WORK/logs/restore-$d.log" -w -t 60 start >/dev/null \
    || fail "$d restore did not start"
done
rto="$(( $(date +%s) - start_s ))"
ok "three domains restored to $TARGET in ${rto}s (RTO evidence)"

# ---- assertions ------------------------------------------------------
[ "$(psql_d identity 5641 "SELECT count(*) FROM accounts WHERE id='marker-1'")" = 1 ] \
  || fail "identity: T1 marker missing after restore"
[ "$(psql_d identity 5641 "SELECT count(*) FROM accounts WHERE id='bad-1'")" = 0 ] \
  || fail "identity: T2 bad row survived restore"
[ "$(psql_d identity 5641 "SELECT count(*) FROM accounts WHERE id='acct-1'")" = 1 ] \
  || fail "identity: T2 delete was replayed"
[ "$(psql_d public 5642 "SELECT count(*) FROM profiles WHERE handle='marker'")" = 1 ] \
  || fail "public: T1 marker missing after restore"
[ "$(psql_d public 5642 "SELECT count(*) FROM profiles WHERE handle='attacker'")" = 0 ] \
  || fail "public: T2 bad row survived restore"
[ "$(psql_d audit 5643 "SELECT count(*) FROM events WHERE payload='marker-1'")" = 1 ] \
  || fail "audit: T1 marker missing after restore"
[ "$(psql_d audit 5643 "SELECT count(*) FROM events WHERE payload='bad-1'")" = 0 ] \
  || fail "audit: T2 forked event survived restore"
ok "aligned PITR: T1 present, T2 absent, in all three domains"

# Cross-domain dangling-reference check.
refs="$(psql_d public 5642 "SELECT verified_ref FROM profiles ORDER BY 1")"
ids="$(psql_d identity 5641 "SELECT id FROM accounts ORDER BY 1")"
for ref in $refs; do
  echo "$ids" | grep -qx "$ref" || fail "dangling public ref $ref not in identity"
done
ok "no dangling public -> identity references"

# Audit hash chain re-verification.
chain_ok="$(psql_d audit 5643 "
  SELECT bool_and(hash = md5(prev_hash || payload)) FROM events")"
[ "$chain_ok" = "t" ] || fail "audit hash chain does not re-verify"
link_ok="$(psql_d audit 5643 "
  SELECT bool_and(e.prev_hash = p.hash) FROM events e
  JOIN events p ON p.seq = e.seq - 1")"
[ "$link_ok" = "t" ] || fail "audit chain links broken"
ok "audit hash chain re-verifies after restore"

# ---- negative 1: truncated archive must not silently promote --------
mkdir -p "$WORK/archive-trunc"
# Empty archive: recovery target unreachable.
cp -a "$WORK/backup/identity" "$WORK/restore/neg-identity"
cat >> "$WORK/restore/neg-identity/postgresql.auto.conf" <<EOF
port = 5741
listen_addresses = '127.0.0.1'
restore_command = 'cp $WORK/archive-trunc/%f %p'
recovery_target_time = '$TARGET'
recovery_target_action = 'promote'
archive_mode = off
fsync = off
EOF
pg touch "$WORK/restore/neg-identity/recovery.signal"
chown -R postgres:postgres "$WORK/restore/neg-identity" "$WORK/archive-trunc"
if pg pg_ctl -D "$WORK/restore/neg-identity" -l "$WORK/logs/neg-trunc.log" -w -t 30 start >/dev/null 2>&1; then
  # Started means it promoted; it must not contain the T1 marker,
  # and promotion before target is itself the failure we forbid.
  fail "truncated archive silently promoted before recovery target"
fi
grep -qiE "recovery ended before|not reached|FATAL" "$WORK/logs/neg-trunc.log" \
  || fail "truncated archive: no fail-closed error in log"
ok "negative: truncated WAL archive fails closed, no silent promotion"

# ---- negative 2: another domain's WAL is refused --------------------
cp -a "$WORK/backup/identity" "$WORK/restore/neg-audit"
cat >> "$WORK/restore/neg-audit/postgresql.auto.conf" <<EOF
port = 5743
listen_addresses = '127.0.0.1'
restore_command = 'cp $WORK/archive/audit/%f %p'
recovery_target_time = '$TARGET'
recovery_target_action = 'promote'
archive_mode = off
fsync = off
EOF
pg touch "$WORK/restore/neg-audit/recovery.signal"
chown -R postgres:postgres "$WORK/restore/neg-audit"
if pg pg_ctl -D "$WORK/restore/neg-audit" -l "$WORK/logs/neg-xdomain.log" -w -t 30 start >/dev/null 2>&1; then
  fail "identity restore accepted audit-domain WAL"
fi
ok "negative: cross-domain WAL refused"

echo "PITR DRILL PASS rto_seconds=$rto target=$TARGET"
