#!/usr/bin/env bash
# WORM restore drill, CI edition (prep for #325, Knip 1/4).
#
# Real containers, no mocks: source PostgreSQL 18 (pinned digest)
# -> roles.sql + synthetic seed -> pg_dump (custom format)
# -> age-encrypt to an ephemeral CI key -> write-once store
# (read-only object + SHA-256 manifest; tamper and wrong-key
# negatives must fail) -> age-decrypt -> restore into a FRESH
# PostgreSQL 18 container -> re-apply roles.sql -> verify FORCE
# RLS + INSERT-only audit with negative probes -> teardown.
#
# Honest scope: this proves the logical-backup + age custody path
# (the kDrive second-copy shape in runbooks/RESTORE-DRILL.md).
# It does NOT prove pgBackRest PITR/WAL replay or Scaleway Object
# Lock; those stay gated on WORM-PROOF.md's canary. The write-once
# store here is filesystem read-only + manifest, labelled as such.
# All passwords/keys are ephemeral CI fixtures generated in this
# script, never printed, and destroyed with the containers.
set -euo pipefail

PG_IMAGE="postgres:18.1-alpine@sha256:d326bec58d3de8d239df60475941522342723934a2598ae59a0281f077681462"
SRC="rout-drill-src"
DST="rout-drill-dst"
WORK="$(mktemp -d)"
CHECKS=0
pass() { CHECKS=$((CHECKS + 1)); echo "PASS $CHECKS: $1"; }
cleanup() {
  docker rm -f "$SRC" "$DST" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

rand_hex() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
SRC_PW="$(rand_hex)"; DST_PW="$(rand_hex)"
ADMIN_PW="$(rand_hex)"; APP_PW="$(rand_hex)"

start_pg() { # name password port
  docker run -d --name "$1" \
    -e POSTGRES_PASSWORD="$2" -e POSTGRES_DB=rout \
    -p "127.0.0.1:$3:5432" --platform linux/amd64 "$PG_IMAGE" >/dev/null
  for _ in $(seq 1 60); do
    docker exec "$1" pg_isready -U postgres -d rout >/dev/null 2>&1 && return 0
    sleep 2
  done
  echo "FAIL: $1 did not become ready" >&2; return 1
}
psql_src() { docker exec -i "$SRC" psql -U postgres -d rout -v ON_ERROR_STOP=1 "$@"; }
psql_dst() { docker exec -i "$DST" psql -U postgres -d rout -v ON_ERROR_STOP=1 "$@"; }
# Login probe on the restored cluster; expects success ($3=ok) or
# failure ($3=fail). Output is discarded so no fixture leaks.
probe() { # user password ok|fail label sql
  local user="$1" pw="$2" expect="$3" label="$4" sql="$5"
  if docker exec -e PGPASSWORD="$pw" "$DST" \
       psql -h 127.0.0.1 -U "$user" -d rout -v ON_ERROR_STOP=1 -qAtc "$sql" \
       >/dev/null 2>&1; then
    [ "$expect" = ok ] || { echo "FAIL (unexpected success): $label" >&2; exit 1; }
  else
    [ "$expect" = fail ] || { echo "FAIL (unexpected failure): $label" >&2; exit 1; }
  fi
  pass "$label"
}
probe_eq() { # user password expected label sql
  local got
  got="$(docker exec -e PGPASSWORD="$2" "$DST" \
    psql -h 127.0.0.1 -U "$1" -d rout -v ON_ERROR_STOP=1 -qAtc "$5")"
  [ "$got" = "$3" ] || { echo "FAIL: $4 (got '$got', want '$3')" >&2; exit 1; }
  pass "$4"
}

echo "== source cluster =="
start_pg "$SRC" "$SRC_PW" 54331
docker cp infra/postgres-eu/postgres/roles.sql "$SRC:/tmp/roles.sql"
docker cp infra/postgres-eu/restore-drill/seed.sql "$SRC:/tmp/seed.sql"
psql_src -f /tmp/roles.sql >/dev/null
psql_src -f /tmp/seed.sql >/dev/null
psql_src -f /tmp/roles.sql >/dev/null
pass "source: roles.sql + seed + roles.sql (audit contract) applied"

echo "== backup: pg_dump -> age -> write-once store =="
age-keygen -o "$WORK/identity.txt" 2>/dev/null
RECIPIENT="$(age-keygen -y "$WORK/identity.txt")"
docker exec "$SRC" pg_dump -U postgres -d rout -Fc > "$WORK/backup.dump"
mkdir -p "$WORK/store"
age -r "$RECIPIENT" -o "$WORK/store/backup.dump.age" "$WORK/backup.dump"
(cd "$WORK/store" && sha256sum backup.dump.age > manifest.sha256)
chmod 444 "$WORK/store/backup.dump.age" "$WORK/store/manifest.sha256"
rm -f "$WORK/backup.dump"
pass "age-encrypted backup stored write-once with SHA-256 manifest"

# Negative: tampered ciphertext must not decrypt.
cp "$WORK/store/backup.dump.age" "$WORK/tampered.age" && chmod +w "$WORK/tampered.age"
python3 -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[-10]^=0xFF; open(p,"wb").write(b)' "$WORK/tampered.age"
if age -d -i "$WORK/identity.txt" -o "$WORK/tampered.dump" "$WORK/tampered.age" 2>/dev/null; then
  echo "FAIL: tampered ciphertext decrypted" >&2; exit 1
fi
pass "negative: tampered age ciphertext refused"
# Negative: wrong ephemeral key must not decrypt.
age-keygen -o "$WORK/wrong-identity.txt" 2>/dev/null
if age -d -i "$WORK/wrong-identity.txt" -o "$WORK/wrong.dump" "$WORK/store/backup.dump.age" 2>/dev/null; then
  echo "FAIL: wrong age key decrypted the backup" >&2; exit 1
fi
pass "negative: wrong age identity refused"
# Negative: manifest mismatch must be caught before restore.
cp "$WORK/store/backup.dump.age" "$WORK/mutated.age" && chmod +w "$WORK/mutated.age"
python3 -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[-20]^=0xFF; open(p,"wb").write(b)' "$WORK/mutated.age"
if (cd "$WORK" && echo "$(cut -d' ' -f1 store/manifest.sha256)  mutated.age" | sha256sum -c - >/dev/null 2>&1); then
  echo "FAIL: mutated object matched the manifest" >&2; exit 1
fi
pass "negative: SHA-256 manifest catches mutated stored object"

echo "== restore into fresh cluster =="
(cd "$WORK/store" && sha256sum -c manifest.sha256 >/dev/null)
age -d -i "$WORK/identity.txt" -o "$WORK/restore.dump" "$WORK/store/backup.dump.age"
start_pg "$DST" "$DST_PW" 54332
docker cp infra/postgres-eu/postgres/roles.sql "$DST:/tmp/roles.sql"
psql_dst -f /tmp/roles.sql >/dev/null
docker cp "$WORK/restore.dump" "$DST:/tmp/restore.dump"
docker exec "$DST" pg_restore -U postgres -d rout --no-owner /tmp/restore.dump
# Ownership back to rout_owner so FORCE RLS binds the owner; then
# roles.sql re-applies the audit contract on the restored tables.
psql_dst >/dev/null <<'SQL'
ALTER TABLE public.users_synth OWNER TO rout_owner;
ALTER TABLE public.security_audit_logs OWNER TO rout_owner;
ALTER TABLE public.schema_migrations OWNER TO rout_owner;
SQL
psql_dst -f /tmp/roles.sql >/dev/null
pass "fresh PG18 restored from age-decrypted dump, roles re-applied"

# Structural assertions on the restored cluster.
psql_dst -At <<'SQL' | grep -qx "force-rls-ok"
SELECT CASE WHEN bool_and(relrowsecurity AND relforcerowsecurity)
            THEN 'force-rls-ok' ELSE 'force-rls-missing' END
FROM pg_class
WHERE relname IN ('users_synth', 'security_audit_logs');
SQL
pass "FORCE RLS present on restored users + audit tables"
[ "$(psql_dst -Atc "SELECT count(*) FROM public.users_synth")" = "2" ]
[ "$(psql_dst -Atc "SELECT current_hash FROM public.security_audit_logs WHERE id = 1")" = "head-hash-synthetic" ]
pass "restored row counts + audit head exact"

# CI-only login fixtures (production roles stay cert-only).
psql_dst >/dev/null <<SQL
ALTER ROLE rout_admin LOGIN PASSWORD '$ADMIN_PW';
ALTER ROLE rout_runtime_app PASSWORD '$APP_PW';
SQL

echo "== negative probes on restored cluster =="
# rout_admin: reads audit, cannot mutate it.
probe_eq rout_admin "$ADMIN_PW" "head-hash-synthetic" \
  "admin reads restored audit head" \
  "SELECT current_hash FROM public.security_audit_logs WHERE id = 1"
probe rout_admin "$ADMIN_PW" fail "negative: admin UPDATE on audit refused" \
  "UPDATE public.security_audit_logs SET current_hash = 'forged'"
probe rout_admin "$ADMIN_PW" fail "negative: admin DELETE on audit refused" \
  "DELETE FROM public.security_audit_logs"
probe rout_admin "$ADMIN_PW" fail "negative: admin TRUNCATE on audit refused" \
  "TRUNCATE public.security_audit_logs"
# App capability: INSERT-only on audit.
probe rout_runtime_app "$APP_PW" ok "app INSERT into audit allowed" \
  "SET ROLE rout_app; INSERT INTO public.security_audit_logs VALUES (2, 'second-hash')"
probe rout_runtime_app "$APP_PW" fail "negative: app SELECT on audit refused (INSERT-only)" \
  "SET ROLE rout_app; SELECT count(*) FROM public.security_audit_logs"
probe rout_runtime_app "$APP_PW" fail "negative: app UPDATE on audit refused" \
  "SET ROLE rout_app; UPDATE public.security_audit_logs SET current_hash = 'forged'"
probe rout_runtime_app "$APP_PW" fail "negative: app DELETE on audit refused" \
  "SET ROLE rout_app; DELETE FROM public.security_audit_logs"
# FORCE RLS on users: subject-bound visibility, no bypass.
probe_eq rout_runtime_app "$APP_PW" "1" \
  "RLS: subject owner-a sees exactly its row" \
  "SET ROLE rout_app; SET app.subject_id = 'owner-a'; SELECT count(*) FROM public.users_synth"
probe_eq rout_runtime_app "$APP_PW" "0" \
  "RLS: no subject GUC sees zero rows (deny by default)" \
  "SET ROLE rout_app; SELECT count(*) FROM public.users_synth"
probe rout_runtime_app "$APP_PW" fail "negative: RLS WITH CHECK blocks cross-subject insert" \
  "SET ROLE rout_app; SET app.subject_id = 'owner-a'; INSERT INTO public.users_synth VALUES ('00000000-0000-4000-8000-000000000003', 'owner-b', 'forged')"
probe rout_runtime_app "$APP_PW" fail "negative: row_security=off bypass refused" \
  "SET ROLE rout_app; SET row_security = off; SELECT count(*) FROM public.users_synth"
probe rout_runtime_app "$APP_PW" fail "negative: app cannot disable RLS" \
  "SET ROLE rout_app; ALTER TABLE public.users_synth DISABLE ROW LEVEL SECURITY"
echo "diag audit acl: $(psql_dst -qAtc "SELECT pg_get_userbyid(relowner) || ' ' || coalesce(relacl::text,'null') FROM pg_class WHERE relname='security_audit_logs'")"
echo "diag app memberships: $(psql_dst -qAtc "SELECT string_agg(g.rolname,',') FROM pg_auth_members am JOIN pg_roles g ON g.oid=am.roleid JOIN pg_roles m ON m.oid=am.member WHERE m.rolname='rout_app'")"
probe rout_runtime_app "$APP_PW" fail "negative: app cannot grant itself audit UPDATE" \
  "SET ROLE rout_app; GRANT UPDATE ON public.security_audit_logs TO rout_app"
# FORCE binds the owner: rout_owner has no users policy, sees none.
[ "$(psql_dst -Atc "SET ROLE rout_owner; SELECT count(*) FROM public.users_synth")" = "0" ]
pass "FORCE RLS binds table owner rout_owner (0 rows, no owner policy)"

echo "RESTORE DRILL PASS: $CHECKS checks (incl. negatives), teardown via trap"
