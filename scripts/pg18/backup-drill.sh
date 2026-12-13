#!/bin/sh
# Encrypted backup restore drill (local only, Fase 5 / P1a).
# Takes a pg_dump custom-format file, encrypts it with age to the offline
# recipient, decrypts it again into a scratch directory, verifies the
# SHA-256 manifest and restores into a THROWAWAY database whose name must
# end in _drill. Refuses anything that looks like production: the drill
# database name is checked, and the source dump is never modified.
#
# Usage:
#   AGE_RECIPIENT=age1... AGE_IDENTITY=/veilig/pad/age-key.txt \
#   DRILL_URL=postgresql://owner@localhost/rout_drill \
#     scripts/pg18/backup-drill.sh /veilig/pad/rout.dump
#
# In production the identity half stays offline (split custody); the drill
# is the one moment it is used, on the operator host, never in CI with a
# real key. CI runs this script with a throwaway keypair.
set -eu
file="${1:-}"
die() { echo "backup_drill_failed: $1" >&2; exit 1; }
[ -n "$file" ] && [ -f "$file" ] || die "dumpbestand vereist"
[ -n "${AGE_RECIPIENT:-}" ] && [ -n "${AGE_IDENTITY:-}" ] && [ -n "${DRILL_URL:-}" ] \
  || die "AGE_RECIPIENT, AGE_IDENTITY en DRILL_URL vereist"
command -v age >/dev/null && command -v pg_restore >/dev/null && command -v psql >/dev/null \
  || die "age/postgresql-client ontbreekt"
case "$DRILL_URL" in
  *_drill|*_drill\?*) ;;
  *) die "DRILL_URL moet op een *_drill database wijzen" ;;
esac
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT INT TERM
umask 077
age -r "$AGE_RECIPIENT" -o "$scratch/backup.dump.age" "$file"
age -d -i "$AGE_IDENTITY" -o "$scratch/backup.dump" "$scratch/backup.dump.age"
# The decrypted bytes must be bit-identical to the source dump.
cmp "$file" "$scratch/backup.dump" || die "decryptie wijkt af van bron"
if [ -f "$file.sha256" ]; then
  (cd "$(dirname "$file")" && sha256sum -c "$(basename "$file").sha256" >/dev/null) \
    || die "checksum mismatch"
fi
existing="$(psql "$DRILL_URL" -Atc "select count(*) from pg_tables where schemaname='public'")"
[ "$existing" = "0" ] || die "drill-database is niet leeg"
pg_restore --dbname="$DRILL_URL" --no-owner --exit-on-error "$scratch/backup.dump"
tables="$(psql "$DRILL_URL" -Atc "select count(*) from pg_tables where schemaname in ('public','neon_auth','vault_enclave')")"
[ "$tables" -gt 100 ] || die "te weinig tabellen na restore ($tables)"
echo "backup_drill_ok tables=$tables"
