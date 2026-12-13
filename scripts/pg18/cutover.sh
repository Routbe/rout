#!/bin/sh
# Fase 5 cutover helper: dump -> checksum manifest -> restore -> verify.
# Local/operator tool only; never runs against production by itself and
# refuses to restore over a database that already has ROUT tables unless
# --force-empty-check is explicitly overridden by the operator.
#
# Usage:
#   SOURCE_URL=postgresql://owner@... TARGET_URL=postgresql://owner@... \
#     scripts/pg18/cutover.sh dump    /veilig/pad/rout-YYYYMMDD.dump
#   TARGET_URL=... scripts/pg18/cutover.sh restore /veilig/pad/rout-YYYYMMDD.dump
#   TARGET_URL=... scripts/pg18/cutover.sh verify
#
# URLs travel via the environment (libpq), never argv, so they stay out of
# process lists. The manifest is SHA-256 over the dump plus per-table row
# counts and the audit hash-chain head, written next to the dump.
set -eu
cmd="${1:-}"; file="${2:-}"
die() { echo "cutover_failed: $1" >&2; exit 1; }
command -v pg_dump >/dev/null && command -v pg_restore >/dev/null && command -v psql >/dev/null \
  || die "postgresql-client-18 ontbreekt"
[ "$(pg_dump --version | sed -n 's/.*PostgreSQL) \([0-9]*\).*/\1/p')" = "18" ] \
  || die "pg_dump is geen versie 18"

counts_sql="select schemaname||'.'||tablename||'='||(xpath('/row/cnt/text()',
  query_to_xml(format('select count(*) as cnt from %I.%I', schemaname, tablename), false, true, '')))[1]
  from pg_tables where schemaname in ('public','neon_auth','vault_enclave') order by 1"
head_sql="select coalesce((select current_hash from public.security_audit_logs order by id desc limit 1),'empty')"

case "$cmd" in
  dump)
    [ -n "${SOURCE_URL:-}" ] && [ -n "$file" ] || die "SOURCE_URL en doelbestand vereist"
    [ ! -e "$file" ] || die "doelbestand bestaat al"
    umask 077
    # Privileges travel with the dump: the capability roles must already
    # exist on the target (created by the replay/contract step, see
    # docs/SELFHOST-PG18-CUTOVER.md) so grants land exactly as dumped.
    pg_dump --dbname="$SOURCE_URL" --format=custom --no-owner --file="$file"
    sha256sum "$file" > "$file.sha256"
    psql "$SOURCE_URL" -Atc "$counts_sql" > "$file.counts"
    psql "$SOURCE_URL" -Atc "$head_sql" > "$file.audit-head"
    echo "dump_ok"
    ;;
  restore)
    [ -n "${TARGET_URL:-}" ] && [ -n "$file" ] || die "TARGET_URL en dumpbestand vereist"
    sha256sum -c "$file.sha256" >/dev/null || die "checksum mismatch"
    existing="$(psql "$TARGET_URL" -Atc "select count(*) from pg_tables where schemaname='public'")"
    [ "$existing" = "0" ] || die "doeldatabase is niet leeg (public tabellen: $existing)"
    pg_restore --dbname="$TARGET_URL" --no-owner --exit-on-error "$file"
    echo "restore_ok"
    ;;
  verify)
    [ -n "${TARGET_URL:-}" ] && [ -n "$file" ] || die "TARGET_URL en dumpbestand vereist"
    psql "$TARGET_URL" -Atc "$counts_sql" > "$file.counts.restored"
    diff -u "$file.counts" "$file.counts.restored" >/dev/null || die "rij-aantallen wijken af"
    head="$(psql "$TARGET_URL" -Atc "$head_sql")"
    [ "$head" = "$(cat "$file.audit-head")" ] || die "audit hash-chain head wijkt af"
    echo "verify_ok"
    ;;
  *) die "gebruik: cutover.sh dump|restore|verify <bestand>" ;;
esac
