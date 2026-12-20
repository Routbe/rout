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

mkdir -p "$WORK/secrets" "$WORK/run-app" "$WORK/run-admin"
chmod 700 "$WORK/secrets" "$WORK/run-app" "$WORK/run-admin"
"$AGE_KEYGEN_BIN" -o "$WORK/secrets/age.key" 2>"$WORK/age.pub"
chmod 600 "$WORK/secrets/age.key"
RECIPIENT=$(grep -o 'age1[0-9a-z]*' "$WORK/age.pub" | head -1)
test -n "$RECIPIENT"

cat >"$WORK/rout.plain.env" <<'EOF'
PUBLIC_ORIGIN=https://rout.be
DATABASE_URL=postgres://rout_app:ci-app-db-password@db.invalid/rout
CRON_SECRET=ci-cron-secret-value-0123456789abcdef
BETTER_AUTH_SECRET=ci-auth-secret-value-0123456789abcdef
READYZ_TOKEN=ci-readyz-app-token-0123456789abcdef
ROUT_VAULT_KEK=ci-vault-kek-value
ROUT_PROVIDER_SIGNING_KEK=ci-signing-kek-value-0123456789abcdef
ROUT_AUDIT_SIGNING_SECRET=ci-audit-secret-value-0123456789abcdef
SCALEWAY_ACCESS_KEY=SCWCIAPP000000000001
SCALEWAY_SECRET_KEY=ci-scaleway-app-secret-0123456789
MAIL_PROVIDER=brevo
BREVO_API_KEY=xkeysib-ciappkey0123456789abcdef
EOF
cat >"$WORK/rout-admin.plain.env" <<'EOF'
MAIL_PROVIDER=brevo
BREVO_API_KEY=xkeysib-ciadminkey0123456789abcde
PUBLIC_ORIGIN=https://rout.dlp.li
DATABASE_URL=postgres://rout_app:ci-app-db-password@db.invalid/rout
BETTER_AUTH_SECRET=ci-auth-secret-value-0123456789abcdef
READYZ_TOKEN=ci-readyz-admin-token-0123456789abcde
SCALEWAY_ACCESS_KEY=SCWCIADM000000000002
SCALEWAY_SECRET_KEY=ci-scaleway-admin-secret-01234567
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
  grep -q "^DATABASE_URL='" "$ROUT_SECRETS_APP_RUNTIME"
  grep -q '^ROUT_VAULT_KEK=' "$ROUT_SECRETS_APP_RUNTIME"
  # Values must be single-quoted literal dotenv (gen6 interpolation
  # blanking; gen11 $$ may not collapse in VM compose 2.26).
  grep -q "^CRON_SECRET='" "$ROUT_SECRETS_APP_RUNTIME"
  if grep -Eq '^(ROUT_VAULT_KEK|CRON_SECRET)=' "$ROUT_SECRETS_ADMIN_RUNTIME"; then
    echo "forbidden material in admin runtime env" >&2; exit 1
  fi
}

expect_fail_closed() {
  label=$1
  # Plant stale plaintext: a failed decrypt must remove it, never reuse it.
  printf 'STALE=1\n' >"$ROUT_SECRETS_APP_RUNTIME"
  printf 'STALE=1\n' >"$ROUT_SECRETS_ADMIN_RUNTIME"
  chmod 600 "$ROUT_SECRETS_APP_RUNTIME" "$ROUT_SECRETS_ADMIN_RUNTIME"
  if python3 scripts/rout-secrets.py >"$WORK/fail.out" 2>"$WORK/fail.err"; then
    echo "negative unexpectedly succeeded: $label" >&2; exit 1
  fi
  test ! -e "$ROUT_SECRETS_APP_RUNTIME"
  test ! -e "$ROUT_SECRETS_ADMIN_RUNTIME"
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
rm -f "$ROUT_SECRETS_APP_RUNTIME" "$ROUT_SECRETS_ADMIN_RUNTIME"
run_ok
echo "secrets_reboot_ok"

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
grep -v '^ROUT_VAULT_KEK=' "$WORK/rout-admin.plain.env" | sed 's/^BREVO_API_KEY=.*/BREVO_API_KEY=xsmtpsib-wrongkind0123456789/' >"$WORK/admin-mail.env"
encrypt "$WORK/admin-mail.env" "$WORK/secrets/rout-admin.env.sops"
expect_fail_closed brevo-key-wrong-kind
grep -v '^ROUT_VAULT_KEK=' "$WORK/rout-admin.plain.env" >"$WORK/admin-mail.env"; echo 'BREVO_ENDPOINT_OVERRIDE=http://127.0.0.1:9/x' >>"$WORK/admin-mail.env"
encrypt "$WORK/admin-mail.env" "$WORK/secrets/rout-admin.env.sops"
expect_fail_closed brevo-override-in-prod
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

# Allowlist + cross-file gates (APP_MODE preflight): identical
# Brevo/READYZ/Scaleway across bundles, admin migration/signing/Stripe
# material and unknown keys all refuse, by name only.
cp "$WORK/rout-admin.plain.env" "$WORK/admin-good.env"
sed 's/^BREVO_API_KEY=.*/BREVO_API_KEY=xkeysib-ciappkey0123456789abcdef/' "$WORK/admin-good.env" >"$WORK/admin-x.env"
encrypt "$WORK/admin-x.env" "$WORK/secrets/rout-admin.env.sops"
expect_fail_closed identical-brevo-across-bundles
sed 's/^READYZ_TOKEN=.*/READYZ_TOKEN=ci-readyz-app-token-0123456789abcdef/' "$WORK/admin-good.env" >"$WORK/admin-x.env"
encrypt "$WORK/admin-x.env" "$WORK/secrets/rout-admin.env.sops"
expect_fail_closed identical-readyz-across-bundles
sed 's/^SCALEWAY_SECRET_KEY=.*/SCALEWAY_SECRET_KEY=ci-scaleway-app-secret-0123456789/' "$WORK/admin-good.env" >"$WORK/admin-x.env"
encrypt "$WORK/admin-x.env" "$WORK/secrets/rout-admin.env.sops"
expect_fail_closed identical-scaleway-across-bundles
for kv in 'MIGRATION_URL=postgres://owner:pw@db.invalid/rout' \
  'ROUT_PROVIDER_SIGNING_KEK=ci-signing-kek-value-0123456789abcdef' \
  'STRIPE_SECRET_KEY=sk_test_ci0123456789' \
  'TOTALLY_UNKNOWN_KEY=ci-unknown'; do
  cp "$WORK/admin-good.env" "$WORK/admin-x.env"; echo "$kv" >>"$WORK/admin-x.env"
  encrypt "$WORK/admin-x.env" "$WORK/secrets/rout-admin.env.sops"
  expect_fail_closed "admin-refused-${kv%%=*}"
done
cp "$WORK/rout.plain.env" "$WORK/app-x.env"; echo 'TOTALLY_UNKNOWN_KEY=ci-unknown' >>"$WORK/app-x.env"
encrypt "$WORK/app-x.env" "$WORK/secrets/rout.env.sops"
expect_fail_closed app-unknown-key
grep -v '^ROUT_PROVIDER_SIGNING_KEK=' "$WORK/rout.plain.env" >"$WORK/app-x.env"
encrypt "$WORK/app-x.env" "$WORK/secrets/rout.env.sops"
expect_fail_closed app-missing-signing-kek
restore_good

# Plaintext must never land on a non-tmpfs runtime directory.
NON_TMPFS_WORK=$(mktemp -d "$PWD/.rout-secrets-negative.XXXXXX")
mkdir -p "$NON_TMPFS_WORK/run-app" "$NON_TMPFS_WORK/run-admin"
chmod 700 "$NON_TMPFS_WORK/run-app" "$NON_TMPFS_WORK/run-admin"
if [ "$(df -T "$NON_TMPFS_WORK" | awk 'NR==2 {print $2}')" != "tmpfs" ]; then
  saved_app=$ROUT_SECRETS_APP_RUNTIME
  saved_admin=$ROUT_SECRETS_ADMIN_RUNTIME
  ROUT_SECRETS_APP_RUNTIME="$NON_TMPFS_WORK/run-app/runtime.env"
  ROUT_SECRETS_ADMIN_RUNTIME="$NON_TMPFS_WORK/run-admin/runtime.env"
  export ROUT_SECRETS_APP_RUNTIME ROUT_SECRETS_ADMIN_RUNTIME
  unset ROUT_SECRETS_ALLOW_NON_TMPFS || true
  expect_fail_closed non-tmpfs-runtime
  ROUT_SECRETS_APP_RUNTIME=$saved_app
  ROUT_SECRETS_ADMIN_RUNTIME=$saved_admin
  export ROUT_SECRETS_APP_RUNTIME ROUT_SECRETS_ADMIN_RUNTIME
else
  echo "negative_skip non-tmpfs-runtime (workspace is tmpfs here)"
fi

# Recovery after every negative: good ciphertext decrypts again.
if [ "$(df -T "$WORK" | awk 'NR==2 {print $2}')" != "tmpfs" ]; then
  export ROUT_SECRETS_ALLOW_NON_TMPFS=1
fi
run_ok
echo "secrets_ci_ok"
