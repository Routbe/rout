#!/bin/sh
# Real age + SOPS proof for rout-secrets.py. No mocks: CI installs pinned
# sops/age binaries, this script generates a throwaway identity, encrypts
# dotenv fixtures, decrypts through the production script, simulates a
# reboot by wiping the runtime dirs, and then proves fail-closed negatives.
set -eu
cd "$(dirname "$0")/.."
SOPS_BIN=${SOPS_BIN:-sops}
AGE_KEYGEN_BIN=${AGE_KEYGEN_BIN:-age-keygen}
command -v "$SOPS_BIN" >/dev/null
command -v "$AGE_KEYGEN_BIN" >/dev/null

WORK=$(mktemp -d)
NON_TMPFS_WORK=""
cleanup() {
  rm -rf "$WORK"
  [ -z "$NON_TMPFS_WORK" ] || rm -rf "$NON_TMPFS_WORK"
}
trap cleanup EXIT INT TERM

mkdir -p "$WORK/secrets" "$WORK/run-app" "$WORK/run-admin" "$WORK/run-cron"
chmod 700 "$WORK/secrets" "$WORK/run-app" "$WORK/run-admin" "$WORK/run-cron"
"$AGE_KEYGEN_BIN" -o "$WORK/secrets/age.key" 2>"$WORK/age.pub"
chmod 600 "$WORK/secrets/age.key"
RECIPIENT=$(grep -o 'age1[0-9a-z]*' "$WORK/age.pub" | head -1)
test -n "$RECIPIENT"

cat >"$WORK/rout.plain.env" <<'EOF'
PUBLIC_ORIGIN=https://rout.be
DATABASE_URL=postgres://ci.invalid/rout?sslmode=require
CRON_SECRET=ci-cron-$fragment-secret-value
BETTER_AUTH_SECRET=ci-auth-secret-value
READYZ_TOKEN=ci-readyz-token-value
ROUT_VAULT_KEK=ci-vault-kek-value
MAIL_PROVIDER=brevo
BREVO_API_KEY=xkeysib-ci0123456789abcdef
EOF
cat >"$WORK/rout-admin.plain.env" <<'EOF'
MAIL_TRANSPORT=infomaniak-smtp
SMTP_HOST=mail.infomaniak.com
SMTP_PORT=465
SMTP_USER_AUTH=auth@rout.be
SMTP_PASS_AUTH=ci-admin-auth-device-password
SMTP_USER_SYSTEM=system@rout.be
SMTP_PASS_SYSTEM=ci-admin-system-device-password
PUBLIC_ORIGIN=https://rout.dlp.li
DATABASE_URL=postgres://ci.invalid/rout?sslmode=require
BETTER_AUTH_SECRET=ci-auth-secret-value
READYZ_TOKEN=ci-readyz-token-value
EOF

encrypt() {
  "$SOPS_BIN" encrypt --age "$RECIPIENT" \
    --input-type binary --output-type binary "$1" >"$2"
  chmod 600 "$2"
}
encrypt "$WORK/rout.plain.env" "$WORK/secrets/rout.env.sops"
encrypt "$WORK/rout-admin.plain.env" "$WORK/secrets/rout-admin.env.sops"
cp "$WORK/secrets/rout.env.sops" "$WORK/rout.env.sops.good"
cp "$WORK/secrets/rout-admin.env.sops" "$WORK/rout-admin.env.sops.good"

export ROUT_SECRETS_DIR="$WORK/secrets"
export ROUT_SECRETS_APP_RUNTIME="$WORK/run-app/runtime.env"
export ROUT_SECRETS_ADMIN_RUNTIME="$WORK/run-admin/runtime.env"
export ROUT_SECRETS_CRON_RUNTIME="$WORK/run-cron/runtime.env"
export ROUT_SECRETS_APP_UID="$(id -u)"
export ROUT_SECRETS_ADMIN_UID="$(id -u)"
export ROUT_SECRETS_SOPS_BIN="$SOPS_BIN"
# GitHub-hosted runners do not guarantee mktemp is tmpfs. Production keeps
# the tmpfs check; the dedicated negative below proves it separately.
if [ "$(df -T "$WORK" | awk 'NR==2 {print $2}')" != "tmpfs" ]; then
  export ROUT_SECRETS_ALLOW_NON_TMPFS=1
fi

run_ok() {
  out=$(python3 scripts/rout-secrets.py)
  echo "$out"
  case "$out" in
    *ci-cron-secret-value*|*ci-auth-secret-value*|*ci-vault-kek-value*)
      echo "secret leaked to stdout" >&2; exit 1 ;;
  esac
  test "$(stat -c %a "$ROUT_SECRETS_APP_RUNTIME")" = 600
  test "$(stat -c %a "$ROUT_SECRETS_ADMIN_RUNTIME")" = 600
  test "$(stat -c %a "$ROUT_SECRETS_CRON_RUNTIME")" = 600
  # Cron env is least-privilege: exactly CRON_SECRET + CLEANUP_ORIGIN
  # (loopback-pinned), never the full app env.
  test "$(grep -c '^[A-Z_]*=' "$ROUT_SECRETS_CRON_RUNTIME")" = 2
  grep -q "^CRON_SECRET='" "$ROUT_SECRETS_CRON_RUNTIME"
  grep -q "^CLEANUP_ORIGIN='http://127.0.0.1:3000'$" "$ROUT_SECRETS_CRON_RUNTIME"
  if grep -Eq 'DATABASE_URL|ROUT_VAULT_KEK|BETTER_AUTH_SECRET' "$ROUT_SECRETS_CRON_RUNTIME"; then
    echo "app material leaked into cron runtime env" >&2; exit 1
  fi
  grep -q "^DATABASE_URL='" "$ROUT_SECRETS_APP_RUNTIME"
  grep -q '^ROUT_VAULT_KEK=' "$ROUT_SECRETS_APP_RUNTIME"
  # Values must be single-quoted literal dotenv (gen6 interpolation
  # blanking; gen11 $$ may not collapse in VM compose 2.26).
  grep -q "^CRON_SECRET='" "$ROUT_SECRETS_APP_RUNTIME"
  if grep -Eq '^(ROUT_VAULT_KEK|CRON_SECRET|BREVO_API_KEY|MAIL_PROVIDER)=' "$ROUT_SECRETS_ADMIN_RUNTIME"; then
    echo "forbidden material in admin runtime env" >&2; exit 1
  fi
}

expect_fail_closed() {
  label=$1
  # Plant stale plaintext: a failed decrypt must remove it, never reuse it.
  printf 'STALE=1\n' >"$ROUT_SECRETS_APP_RUNTIME"
  printf 'STALE=1\n' >"$ROUT_SECRETS_ADMIN_RUNTIME"
  printf 'STALE=1\n' >"$ROUT_SECRETS_CRON_RUNTIME"
  chmod 600 "$ROUT_SECRETS_APP_RUNTIME" "$ROUT_SECRETS_ADMIN_RUNTIME" "$ROUT_SECRETS_CRON_RUNTIME"
  if python3 scripts/rout-secrets.py >"$WORK/fail.out" 2>"$WORK/fail.err"; then
    echo "negative unexpectedly succeeded: $label" >&2; exit 1
  fi
  test ! -e "$ROUT_SECRETS_APP_RUNTIME"
  test ! -e "$ROUT_SECRETS_ADMIN_RUNTIME"
  test ! -e "$ROUT_SECRETS_CRON_RUNTIME"
  if grep -Eq 'ci-cron-secret-value|ci-auth-secret-value|ci-vault-kek-value' \
      "$WORK/fail.out" "$WORK/fail.err"; then
    echo "secret leaked in failure output: $label" >&2; exit 1
  fi
  echo "negative_ok $label"
}

restore_good() {
  cp "$WORK/rout.env.sops.good" "$WORK/secrets/rout.env.sops"
  cp "$WORK/rout-admin.env.sops.good" "$WORK/secrets/rout-admin.env.sops"
  chmod 600 "$WORK/secrets/rout.env.sops" "$WORK/secrets/rout-admin.env.sops"
  chmod 600 "$WORK/secrets/age.key"
}

# First boot.
run_ok
echo "secrets_boot_ok"
# Reboot simulation: tmpfs runtime is empty again, ciphertext+identity stay.
rm -f "$ROUT_SECRETS_APP_RUNTIME" "$ROUT_SECRETS_ADMIN_RUNTIME" "$ROUT_SECRETS_CRON_RUNTIME"
run_ok
echo "secrets_reboot_ok"
# Gen30 first-apply regression: the previous generation agent does not
# create /run/rout-cron, so rout-secrets.py must create a missing runtime
# directory itself (0700) instead of failing the activate + rollback.
rm -rf "$WORK/run-cron"
run_ok
test "$(stat -c %a "$WORK/run-cron")" = 700
echo "secrets_missing_cron_dir_ok"

# Wrong age identity.
"$AGE_KEYGEN_BIN" -o "$WORK/wrong.key" 2>/dev/null
chmod 600 "$WORK/wrong.key"
cp "$WORK/secrets/age.key" "$WORK/age.key.good"
cp "$WORK/wrong.key" "$WORK/secrets/age.key"
expect_fail_closed wrong-age-identity
cp "$WORK/age.key.good" "$WORK/secrets/age.key"
chmod 600 "$WORK/secrets/age.key"

# Tampered ciphertext (SOPS MAC must refuse).
python3 - "$WORK/secrets/rout.env.sops" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
data = p.read_bytes().replace(b"data:", b"data:X", 1)
p.write_bytes(data)
PY
expect_fail_closed tampered-ciphertext
restore_good

# Forbidden KEK material in the admin env.
cat >>"$WORK/rout-admin.plain.env" <<'EOF'
ROUT_VAULT_KEK=must-never-reach-admin
EOF
encrypt "$WORK/rout-admin.plain.env" "$WORK/secrets/rout-admin.env.sops"
expect_fail_closed admin-forbidden-kek
restore_good

# Missing required key / placeholder value.
grep -v '^READYZ_TOKEN=' "$WORK/rout.plain.env" >"$WORK/rout-missing.env"
encrypt "$WORK/rout-missing.env" "$WORK/secrets/rout.env.sops"
expect_fail_closed missing-required-key
sed 's/^READYZ_TOKEN=.*/READYZ_TOKEN=<redacted>/' \
  "$WORK/rout.plain.env" >"$WORK/rout-placeholder.env"
encrypt "$WORK/rout-placeholder.env" "$WORK/secrets/rout.env.sops"
expect_fail_closed placeholder-value
restore_good

# Mail contract: SMTP provider, MAIL_TRANSPORT, bad Brevo key and the
# CI fake override all refuse (sign-in mail would silently drop).
sed 's/^MAIL_PROVIDER=.*/MAIL_PROVIDER=infomaniak/' "$WORK/rout.plain.env" >"$WORK/rout-mail.env"
encrypt "$WORK/rout-mail.env" "$WORK/secrets/rout.env.sops"
expect_fail_closed mail-provider-not-brevo
cp "$WORK/rout.plain.env" "$WORK/rout-mail.env"; echo 'MAIL_TRANSPORT=infomaniak-smtp' >>"$WORK/rout-mail.env"
encrypt "$WORK/rout-mail.env" "$WORK/secrets/rout.env.sops"
expect_fail_closed mail-transport-set
grep -v '^ROUT_VAULT_KEK=' "$WORK/rout-admin.plain.env" >"$WORK/admin-mail.env"; echo 'BREVO_API_KEY=xkeysib-ci0123456789abcdef' >>"$WORK/admin-mail.env"
encrypt "$WORK/admin-mail.env" "$WORK/secrets/rout-admin.env.sops"
expect_fail_closed brevo-key-in-admin
grep -v '^ROUT_VAULT_KEK=' "$WORK/rout-admin.plain.env" | sed 's/^SMTP_HOST=.*/SMTP_HOST=evil.example.com/' >"$WORK/admin-mail.env"
encrypt "$WORK/admin-mail.env" "$WORK/secrets/rout-admin.env.sops"
expect_fail_closed admin-smtp-host-not-pinned
grep -v '^ROUT_VAULT_KEK=' "$WORK/rout-admin.plain.env" | sed 's/^SMTP_PORT=.*/SMTP_PORT=587/' >"$WORK/admin-mail.env"
encrypt "$WORK/admin-mail.env" "$WORK/secrets/rout-admin.env.sops"
expect_fail_closed admin-smtp-port-not-465
grep -v '^ROUT_VAULT_KEK=' "$WORK/rout-admin.plain.env" | grep -v '^SMTP_PASS_AUTH=' >"$WORK/admin-mail.env"
encrypt "$WORK/admin-mail.env" "$WORK/secrets/rout-admin.env.sops"
expect_fail_closed admin-smtp-pass-missing
restore_good

# Identity permissions and symlink ciphertext are refused before decrypt.
chmod 644 "$WORK/secrets/age.key"
expect_fail_closed identity-mode-too-wide
chmod 600 "$WORK/secrets/age.key"
mv "$WORK/secrets/rout.env.sops" "$WORK/rout.real.sops"
ln -s "$WORK/rout.real.sops" "$WORK/secrets/rout.env.sops"
expect_fail_closed symlink-ciphertext
rm "$WORK/secrets/rout.env.sops"
mv "$WORK/rout.real.sops" "$WORK/secrets/rout.env.sops"
chmod 600 "$WORK/secrets/rout.env.sops"

# Plaintext must never land on a non-tmpfs runtime directory.
NON_TMPFS_WORK=$(mktemp -d "$PWD/.rout-secrets-negative.XXXXXX")
mkdir -p "$NON_TMPFS_WORK/run-app" "$NON_TMPFS_WORK/run-admin" "$NON_TMPFS_WORK/run-cron"
chmod 700 "$NON_TMPFS_WORK/run-app" "$NON_TMPFS_WORK/run-admin" "$NON_TMPFS_WORK/run-cron"
if [ "$(df -T "$NON_TMPFS_WORK" | awk 'NR==2 {print $2}')" != "tmpfs" ]; then
  saved_app=$ROUT_SECRETS_APP_RUNTIME
  saved_admin=$ROUT_SECRETS_ADMIN_RUNTIME
  saved_cron=$ROUT_SECRETS_CRON_RUNTIME
  ROUT_SECRETS_APP_RUNTIME="$NON_TMPFS_WORK/run-app/runtime.env"
  ROUT_SECRETS_ADMIN_RUNTIME="$NON_TMPFS_WORK/run-admin/runtime.env"
  ROUT_SECRETS_CRON_RUNTIME="$NON_TMPFS_WORK/run-cron/runtime.env"
  export ROUT_SECRETS_APP_RUNTIME ROUT_SECRETS_ADMIN_RUNTIME ROUT_SECRETS_CRON_RUNTIME
  unset ROUT_SECRETS_ALLOW_NON_TMPFS || true
  expect_fail_closed non-tmpfs-runtime
  ROUT_SECRETS_APP_RUNTIME=$saved_app
  ROUT_SECRETS_ADMIN_RUNTIME=$saved_admin
  ROUT_SECRETS_CRON_RUNTIME=$saved_cron
  export ROUT_SECRETS_APP_RUNTIME ROUT_SECRETS_ADMIN_RUNTIME ROUT_SECRETS_CRON_RUNTIME
else
  echo "negative_skip non-tmpfs-runtime (workspace is tmpfs here)"
fi

# Recovery after every negative: good ciphertext decrypts again.
if [ "$(df -T "$WORK" | awk 'NR==2 {print $2}')" != "tmpfs" ]; then
  export ROUT_SECRETS_ALLOW_NON_TMPFS=1
fi
run_ok
echo "secrets_ci_ok"
