#!/bin/sh
# Real age + SOPS proof for rout-secrets.py. No mocks: CI installs pinned
# sops/age binaries, this script generates a throwaway identity, encrypts
# dotenv fixtures, decrypts through the production script, simulates a
# reboot by wiping the runtime dirs, and then proves fail-closed negatives.
set -eu
cd "$(dirname "$0")/.."
SOPS_BIN=${SOPS_BIN:-sops}
AGE_KEYGEN_BIN=${AGE_KEYGEN_BIN:-age-keygen}
# age binary sits beside age-keygen in the pinned CI tarball.
AGE_BIN=${AGE_BIN:-$(dirname "$AGE_KEYGEN_BIN")/age}
[ -x "$AGE_BIN" ] || AGE_BIN=age
command -v "$SOPS_BIN" >/dev/null
command -v "$AGE_KEYGEN_BIN" >/dev/null
command -v "$AGE_BIN" >/dev/null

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
SCALEWAY_ACCESS_KEY=ci-old-scaleway-access
SCALEWAY_SECRET_KEY=ci-old-scaleway-secret
SMTP_PASS_AUTH=ci-old-smtp-auth
SMTP_PASS_SYSTEM=ci-old-smtp-system
ALTCHA_HMAC_KEY=ci-old-altcha-hmac-key-0123456789abcdef0123456789
ALTCHA_HMAC_KEY_PREVIOUS=ci-old-altcha-previous-key-0123456789abcdef01
CARD_LIVENESS_SECRET=ci-old-card-liveness-secret-0123456789abcdef
MASTODON_STATE_SECRET=ci-old-mastodon-state-secret-0123456789abcdef
MASTODON_STATE_SECRET_PREVIOUS=ci-old-mastodon-previous-secret-0123456789abc
ADMIN_BOOTSTRAP_TOKEN=ci-old-bootstrap-token-rout
ROUT_AUDIT_SIGNING_SECRET=ci-legacy-hmac-secret
EOF
cat >"$WORK/rout-admin.plain.env" <<'EOF'
MAIL_PROVIDER=brevo
BREVO_API_KEY=xkeysib-ci0123456789abcdef
PUBLIC_ORIGIN=https://rout.dlp.li
DATABASE_URL=postgres://ci.invalid/rout?sslmode=require
BETTER_AUTH_SECRET=ci-auth-secret-value
READYZ_TOKEN=ci-readyz-token-value
SMTP_PASS_AUTH=ci-admin-smtp-auth
ALTCHA_HMAC_KEY=ci-admin-old-altcha-key-0123456789abcdef01234
ADMIN_BOOTSTRAP_TOKEN=ci-old-bootstrap-token-admin
CI_ADMIN_SENTINEL=ci-admin-sentinel-unchanged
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
export ROUT_SECRETS_AGE_BIN="$AGE_BIN"
# GitHub-hosted runners do not guarantee mktemp is tmpfs. Production keeps
# the tmpfs check; the dedicated negative below proves it separately.
if [ "$(df -T "$WORK" | awk 'NR==2 {print $2}')" != "tmpfs" ]; then
  export ROUT_SECRETS_ALLOW_NON_TMPFS=1
fi

run_ok() {
  out=$(python3 scripts/rout-secrets.py)
  echo "$out"
  case "$out" in
    *ci-cron-secret-value*|*ci-new-cron-secret*|*ci-new-altcha-hmac*|*ci-auth-secret-value*|*ci-vault-kek-value*|*ci-new-scaleway-secret*|*ci-old-smtp-auth*)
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
  if grep -Eq '^(ROUT_VAULT_KEK|CRON_SECRET)=' "$ROUT_SECRETS_ADMIN_RUNTIME"; then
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


# The non-tmpfs negative above unset the CI allowance; restore it.
if [ "$(df -T "$WORK" | awk 'NR==2 {print $2}')" != "tmpfs" ]; then
  export ROUT_SECRETS_ALLOW_NON_TMPFS=1
fi

# --- Rout-only overlay (fase-5 batch 1): real age ciphertext, allowlist
# merge, SMTP_PASS_* unset in rout only, admin byte-untouched in effect.
encrypt_overlay() {
  "$AGE_BIN" --encrypt --recipient "$RECIPIENT" --output "$2" "$1"
  chmod 600 "$2"
}
cat >"$WORK/overlay.plain.env" <<'EOF'
# bridging keys, rout only
BREVO_API_KEY=xkeysib-ci9876543210fedcba
SCALEWAY_ACCESS_KEY=ci-new-scaleway-access
SCALEWAY_SECRET_KEY=ci-new-scaleway-secret
SMTP_PASS_AUTH=
EOF
encrypt_overlay "$WORK/overlay.plain.env" "$WORK/overlay.env.age"

# Pre-install check: validates merged rout env, writes nothing, and a
# failure must never remove live runtime files.
rm -f "$ROUT_SECRETS_APP_RUNTIME" "$ROUT_SECRETS_ADMIN_RUNTIME" "$ROUT_SECRETS_CRON_RUNTIME"
out=$(python3 scripts/rout-secrets.py --check-overlay "$WORK/overlay.env.age")
echo "$out"
case "$out" in
  *"overlay_check_ok"*"unset=SMTP_PASS_AUTH,SMTP_PASS_SYSTEM"*"admin=untouched"*) ;;
  *) echo "overlay check marker wrong: $out" >&2; exit 1 ;;
esac
case "$out" in
  *ci-new-scaleway-secret*|*xkeysib-ci9876543210fedcba*)
    echo "overlay value leaked to stdout" >&2; exit 1 ;;
esac
test ! -e "$ROUT_SECRETS_APP_RUNTIME"
echo "overlay_check_ok"

expect_check_fail() {
  label=$1
  printf 'STALE=1\n' >"$ROUT_SECRETS_APP_RUNTIME"
  chmod 600 "$ROUT_SECRETS_APP_RUNTIME"
  if python3 scripts/rout-secrets.py --check-overlay "$2" >"$WORK/fail.out" 2>"$WORK/fail.err"; then
    echo "overlay check unexpectedly succeeded: $label" >&2; exit 1
  fi
  # Check mode is read-only: stale runtime stays exactly as planted.
  grep -q '^STALE=1$' "$ROUT_SECRETS_APP_RUNTIME"
  if grep -Eq 'ci-new-scaleway-secret|ci-old-smtp-auth' "$WORK/fail.out" "$WORK/fail.err"; then
    echo "secret leaked in overlay check failure: $label" >&2; exit 1
  fi
  echo "overlay_check_negative_ok $label"
}
cp "$WORK/overlay.plain.env" "$WORK/overlay-bad.env"; echo 'DATABASE_URL=postgres://evil.invalid/x' >>"$WORK/overlay-bad.env"
encrypt_overlay "$WORK/overlay-bad.env" "$WORK/overlay-bad.age"
expect_check_fail overlay-unknown-key "$WORK/overlay-bad.age"
grep -v '^SCALEWAY_SECRET_KEY=' "$WORK/overlay.plain.env" >"$WORK/overlay-bad.env"
encrypt_overlay "$WORK/overlay-bad.env" "$WORK/overlay-bad.age"
expect_check_fail overlay-missing-key "$WORK/overlay-bad.age"
sed 's/^SMTP_PASS_AUTH=.*/SMTP_PASS_AUTH=ci-new-smtp/' "$WORK/overlay.plain.env" >"$WORK/overlay-bad.env"
encrypt_overlay "$WORK/overlay-bad.env" "$WORK/overlay-bad.age"
expect_check_fail overlay-smtp-nonempty "$WORK/overlay-bad.age"
sed 's/^BREVO_API_KEY=.*/BREVO_API_KEY=xsmtpsib-wrongkind0123456789/' "$WORK/overlay.plain.env" >"$WORK/overlay-bad.env"
encrypt_overlay "$WORK/overlay-bad.env" "$WORK/overlay-bad.age"
expect_check_fail overlay-brevo-wrong-kind "$WORK/overlay-bad.age"
sed 's/^SCALEWAY_ACCESS_KEY=.*/SCALEWAY_ACCESS_KEY=/' "$WORK/overlay.plain.env" >"$WORK/overlay-bad.env"
encrypt_overlay "$WORK/overlay-bad.env" "$WORK/overlay-bad.age"
expect_check_fail overlay-empty-value "$WORK/overlay-bad.age"

# Installed overlay applies at boot: rout gets new keys, SMTP_PASS_*
# gone from rout, admin keeps old Brevo + its own SMTP_PASS_AUTH.
cp "$WORK/overlay.env.age" "$WORK/secrets/rout-overlay.env.age"
chmod 600 "$WORK/secrets/rout-overlay.env.age"
out=$(run_ok)
echo "$out"
case "$out" in
  *"overlay=rout-only"*"unset=SMTP_PASS_AUTH,SMTP_PASS_SYSTEM"*) ;;
  *) echo "overlay boot marker wrong: $out" >&2; exit 1 ;;
esac
grep -q "^BREVO_API_KEY='xkeysib-ci9876543210fedcba'$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^SCALEWAY_ACCESS_KEY='ci-new-scaleway-access'$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^SCALEWAY_SECRET_KEY='ci-new-scaleway-secret'$" "$ROUT_SECRETS_APP_RUNTIME"
if grep -Eq '^SMTP_PASS_' "$ROUT_SECRETS_APP_RUNTIME"; then
  echo "SMTP_PASS survived overlay in rout runtime" >&2; exit 1
fi
grep -q "^BREVO_API_KEY='xkeysib-ci0123456789abcdef'$" "$ROUT_SECRETS_ADMIN_RUNTIME"
grep -q "^SMTP_PASS_AUTH='ci-admin-smtp-auth'$" "$ROUT_SECRETS_ADMIN_RUNTIME"
if grep -Eq '^SCALEWAY_' "$ROUT_SECRETS_ADMIN_RUNTIME"; then
  echo "overlay leaked into admin runtime" >&2; exit 1
fi
echo "overlay_boot_ok"

# --- Overlay patch (Scaleway pair stacked on the overlay): Brevo and
# the SMTP unset come from the installed overlay, only the Scaleway
# pair is replaced. A patch carrying BREVO_API_KEY is refused.
cat >"$WORK/patch.plain.env" <<'EOF'
SCALEWAY_ACCESS_KEY=ci-corrected-scaleway-access
SCALEWAY_SECRET_KEY=ci-corrected-scaleway-secret
SMTP_PASS_AUTH=
SMTP_PASS_SYSTEM=
EOF
encrypt_overlay "$WORK/patch.plain.env" "$WORK/patch.env.age"
out=$(python3 scripts/rout-secrets.py --check-overlay-patch "$WORK/patch.env.age")
echo "$out"
case "$out" in
  *"overlay_patch_check_ok"*"set=SCALEWAY_ACCESS_KEY,SCALEWAY_SECRET_KEY"*"brevo=preserved-from-overlay"*"unset=SMTP_PASS_AUTH,SMTP_PASS_SYSTEM"*"admin=untouched"*) ;;
  *) echo "patch check marker wrong: $out" >&2; exit 1 ;;
esac
case "$out" in
  *ci-corrected-scaleway-secret*|*xkeysib-ci9876543210fedcba*)
    echo "patch value leaked to stdout" >&2; exit 1 ;;
esac
echo "overlay_patch_check_ok"

expect_patch_check_fail() {
  label=$1
  printf 'STALE=1\n' >"$ROUT_SECRETS_APP_RUNTIME"
  chmod 600 "$ROUT_SECRETS_APP_RUNTIME"
  if python3 scripts/rout-secrets.py --check-overlay-patch "$2" >"$WORK/fail.out" 2>"$WORK/fail.err"; then
    echo "patch check unexpectedly succeeded: $label" >&2; exit 1
  fi
  grep -q '^STALE=1$' "$ROUT_SECRETS_APP_RUNTIME"
  if grep -Eq 'ci-corrected-scaleway-secret|ci-new-scaleway-secret' \
      "$WORK/fail.out" "$WORK/fail.err"; then
    echo "secret leaked in patch check failure: $label" >&2; exit 1
  fi
  echo "overlay_patch_check_negative_ok $label"
}
cp "$WORK/patch.plain.env" "$WORK/patch-bad.env"; echo 'BREVO_API_KEY=xkeysib-ci9876543210fedcba' >>"$WORK/patch-bad.env"
encrypt_overlay "$WORK/patch-bad.env" "$WORK/patch-bad.age"
expect_patch_check_fail patch-brevo-key "$WORK/patch-bad.age"
grep -v '^SCALEWAY_SECRET_KEY=' "$WORK/patch.plain.env" >"$WORK/patch-bad.env"
encrypt_overlay "$WORK/patch-bad.env" "$WORK/patch-bad.age"
expect_patch_check_fail patch-missing-key "$WORK/patch-bad.age"
sed 's/^SMTP_PASS_AUTH=.*/SMTP_PASS_AUTH=ci-new-smtp/' "$WORK/patch.plain.env" >"$WORK/patch-bad.env"
encrypt_overlay "$WORK/patch-bad.env" "$WORK/patch-bad.age"
expect_patch_check_fail patch-smtp-nonempty "$WORK/patch-bad.age"

# Installed patch applies at boot stacked on the overlay.
cp "$WORK/patch.env.age" "$WORK/secrets/rout-overlay-patch.env.age"
chmod 600 "$WORK/secrets/rout-overlay-patch.env.age"
out=$(run_ok)
echo "$out"
case "$out" in
  *"overlay=rout-only"*"patch=rout-only set=SCALEWAY_ACCESS_KEY,SCALEWAY_SECRET_KEY"*) ;;
  *) echo "patch boot marker wrong: $out" >&2; exit 1 ;;
esac
grep -q "^BREVO_API_KEY='xkeysib-ci9876543210fedcba'$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^SCALEWAY_ACCESS_KEY='ci-corrected-scaleway-access'$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^SCALEWAY_SECRET_KEY='ci-corrected-scaleway-secret'$" "$ROUT_SECRETS_APP_RUNTIME"
if grep -Eq '^SMTP_PASS_' "$ROUT_SECRETS_APP_RUNTIME"; then
  echo "SMTP_PASS survived patch in rout runtime" >&2; exit 1
fi
grep -q "^BREVO_API_KEY='xkeysib-ci0123456789abcdef'$" "$ROUT_SECRETS_ADMIN_RUNTIME"
grep -q "^SMTP_PASS_AUTH='ci-admin-smtp-auth'$" "$ROUT_SECRETS_ADMIN_RUNTIME"
echo "overlay_patch_boot_ok"

# A patch without its overlay fails closed (it would revert Brevo to
# the bundle key and restore SMTP_PASS_*), at check and at boot.
mv "$WORK/secrets/rout-overlay.env.age" "$WORK/overlay.env.age.installed"
if python3 scripts/rout-secrets.py --check-overlay-patch "$WORK/patch.env.age" >"$WORK/fail.out" 2>"$WORK/fail.err"; then
  echo "patch check without overlay unexpectedly succeeded" >&2; exit 1
fi
echo "overlay_patch_check_negative_ok patch-without-overlay"
expect_fail_closed patch-without-overlay
mv "$WORK/overlay.env.age.installed" "$WORK/secrets/rout-overlay.env.age"
chmod 600 "$WORK/secrets/rout-overlay.env.age"
rm "$WORK/secrets/rout-overlay-patch.env.age"

# --- Audit overlay (#286 Ed25519 checkpoint signer stacked last):
# exactly private key + REQUIRE=1 + UA salt in rout, legacy HMAC
# retained as verify key, admin untouched. Overlay is installed at
# this point (patch was removed above), so stacking is exercised.
cat >"$WORK/audit.plain.env" <<'EOF'
ROUT_AUDIT_SIGNING_PRIVATE_KEY=MC4CAQAwBQYDK2VwBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g
ROUT_AUDIT_REQUIRE_ED25519=1
ROUT_AUDIT_UA_SALT=ci-audit-ua-salt-0123456789abcdef
EOF
encrypt_overlay "$WORK/audit.plain.env" "$WORK/audit.env.age"
rm -f "$ROUT_SECRETS_APP_RUNTIME" "$ROUT_SECRETS_ADMIN_RUNTIME" "$ROUT_SECRETS_CRON_RUNTIME"
out=$(python3 scripts/rout-secrets.py --check-overlay-audit "$WORK/audit.env.age")
echo "$out"
case "$out" in
  *"overlay_audit_check_ok"*"require_ed25519=1"*"hmac_verify=retained"*"admin=untouched"*) ;;
  *) echo "audit check marker wrong: $out" >&2; exit 1 ;;
esac
case "$out" in
  *MC4CAQAwBQYDK2Vw*|*ci-audit-ua-salt*|*ci-legacy-hmac-secret*)
    echo "audit value leaked to stdout" >&2; exit 1 ;;
esac
test ! -e "$ROUT_SECRETS_APP_RUNTIME"
echo "overlay_audit_check_ok"

expect_audit_check_fail() {
  label=$1
  printf 'STALE=1\n' >"$ROUT_SECRETS_APP_RUNTIME"
  chmod 600 "$ROUT_SECRETS_APP_RUNTIME"
  if python3 scripts/rout-secrets.py --check-overlay-audit "$2" >"$WORK/fail.out" 2>"$WORK/fail.err"; then
    echo "audit check unexpectedly succeeded: $label" >&2; exit 1
  fi
  grep -q '^STALE=1$' "$ROUT_SECRETS_APP_RUNTIME"
  if grep -Eq 'MC4CAQAwBQYDK2Vw|ci-audit-ua-salt|ci-legacy-hmac-secret' \
      "$WORK/fail.out" "$WORK/fail.err"; then
    echo "secret leaked in audit check failure: $label" >&2; exit 1
  fi
  echo "overlay_audit_check_negative_ok $label"
}
cp "$WORK/audit.plain.env" "$WORK/audit-bad.env"; echo 'DATABASE_URL=ci-audit-bad' >>"$WORK/audit-bad.env"
encrypt_overlay "$WORK/audit-bad.env" "$WORK/audit-bad.age"
expect_audit_check_fail audit-unknown-key "$WORK/audit-bad.age"
cp "$WORK/audit.plain.env" "$WORK/audit-bad.env"; echo 'ROUT_AUDIT_SIGNING_SECRET=ci-legacy-hmac-secret' >>"$WORK/audit-bad.env"
encrypt_overlay "$WORK/audit-bad.env" "$WORK/audit-bad.age"
expect_audit_check_fail audit-hmac-key "$WORK/audit-bad.age"
sed 's/^ROUT_AUDIT_REQUIRE_ED25519=.*/ROUT_AUDIT_REQUIRE_ED25519=0/' "$WORK/audit.plain.env" >"$WORK/audit-bad.env"
encrypt_overlay "$WORK/audit-bad.env" "$WORK/audit-bad.age"
expect_audit_check_fail audit-require-zero "$WORK/audit-bad.age"
grep -v '^ROUT_AUDIT_UA_SALT=' "$WORK/audit.plain.env" >"$WORK/audit-bad.env"
encrypt_overlay "$WORK/audit-bad.env" "$WORK/audit-bad.age"
expect_audit_check_fail audit-missing-salt "$WORK/audit-bad.age"
sed 's/^ROUT_AUDIT_UA_SALT=.*/ROUT_AUDIT_UA_SALT=short/' "$WORK/audit.plain.env" >"$WORK/audit-bad.env"
encrypt_overlay "$WORK/audit-bad.env" "$WORK/audit-bad.age"
expect_audit_check_fail audit-short-salt "$WORK/audit-bad.age"
sed 's/^ROUT_AUDIT_SIGNING_PRIVATE_KEY=.*/ROUT_AUDIT_SIGNING_PRIVATE_KEY=MC4CAQAwBQYDK2UDBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g/' "$WORK/audit.plain.env" >"$WORK/audit-bad.env"
encrypt_overlay "$WORK/audit-bad.env" "$WORK/audit-bad.age"
expect_audit_check_fail audit-wrong-algorithm-key "$WORK/audit-bad.age"
sed 's/^ROUT_AUDIT_SIGNING_PRIVATE_KEY=.*/ROUT_AUDIT_SIGNING_PRIVATE_KEY=MC4CAQAwBQYDK2Vw/' "$WORK/audit.plain.env" >"$WORK/audit-bad.env"
encrypt_overlay "$WORK/audit-bad.env" "$WORK/audit-bad.age"
expect_audit_check_fail audit-truncated-key "$WORK/audit-bad.age"
cp "$WORK/audit.plain.env" "$WORK/audit-bad.env"; echo 'SMTP_PASS_AUTH=' >>"$WORK/audit-bad.env"
encrypt_overlay "$WORK/audit-bad.env" "$WORK/audit-bad.age"
expect_audit_check_fail audit-smtp-unset "$WORK/audit-bad.age"

# Installed audit overlay applies at boot stacked on the overlay:
# signer keys in rout only, HMAC retained, SMTP unset preserved,
# admin carries no audit material.
cp "$WORK/audit.env.age" "$WORK/secrets/rout-overlay-audit.env.age"
chmod 600 "$WORK/secrets/rout-overlay-audit.env.age"
out=$(run_ok)
echo "$out"
case "$out" in
  *"audit=rout-only"*"require_ed25519=1"*"hmac_verify=retained"*) ;;
  *) echo "audit boot marker wrong: $out" >&2; exit 1 ;;
esac
grep -q "^ROUT_AUDIT_SIGNING_PRIVATE_KEY='MC4CAQAwBQYDK2VwBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g'$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^ROUT_AUDIT_REQUIRE_ED25519='1'$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^ROUT_AUDIT_UA_SALT='ci-audit-ua-salt-0123456789abcdef'$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^ROUT_AUDIT_SIGNING_SECRET='ci-legacy-hmac-secret'$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^BREVO_API_KEY='xkeysib-ci9876543210fedcba'$" "$ROUT_SECRETS_APP_RUNTIME"
if grep -Eq '^SMTP_PASS_' "$ROUT_SECRETS_APP_RUNTIME"; then
  echo "SMTP_PASS survived audit boot in rout runtime" >&2; exit 1
fi
if grep -Eq '^ROUT_AUDIT_' "$ROUT_SECRETS_ADMIN_RUNTIME"; then
  echo "audit overlay leaked into admin runtime" >&2; exit 1
fi
echo "overlay_audit_boot_ok"

# Audit overlay survives overlay removal (disjoint keys; dropping it
# would silently downgrade signing to HMAC): bundle Brevo/SMTP
# return, signer keys stay.
mv "$WORK/secrets/rout-overlay.env.age" "$WORK/overlay.env.age.installed"
out=$(run_ok)
echo "$out"
grep -q "^BREVO_API_KEY='xkeysib-ci0123456789abcdef'$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^SMTP_PASS_AUTH='ci-old-smtp-auth'$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^ROUT_AUDIT_REQUIRE_ED25519='1'$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^ROUT_AUDIT_SIGNING_SECRET='ci-legacy-hmac-secret'$" "$ROUT_SECRETS_APP_RUNTIME"
echo "overlay_audit_survives_overlay_removal_ok"
mv "$WORK/overlay.env.age.installed" "$WORK/secrets/rout-overlay.env.age"
chmod 600 "$WORK/secrets/rout-overlay.env.age"

# Installed bad audit overlay fails closed at boot (runtime removed);
# mode/symlink refused like the other overlays.
cp "$WORK/audit.plain.env" "$WORK/audit-bad.env"; echo 'READYZ_TOKEN=ci-audit-bad' >>"$WORK/audit-bad.env"
encrypt_overlay "$WORK/audit-bad.env" "$WORK/secrets/rout-overlay-audit.env.age"
expect_fail_closed audit-installed-unknown-key
chmod 644 "$WORK/secrets/rout-overlay-audit.env.age"
expect_fail_closed audit-mode-too-wide
rm "$WORK/secrets/rout-overlay-audit.env.age"
ln -s "$WORK/audit.env.age" "$WORK/secrets/rout-overlay-audit.env.age"
expect_fail_closed audit-symlink
rm "$WORK/secrets/rout-overlay-audit.env.age"
run_ok
if grep -Eq '^ROUT_AUDIT_SIGNING_PRIVATE_KEY=' "$ROUT_SECRETS_APP_RUNTIME"; then
  echo "audit signer survived audit overlay removal" >&2; exit 1
fi
grep -q "^ROUT_AUDIT_SIGNING_SECRET='ci-legacy-hmac-secret'$" "$ROUT_SECRETS_APP_RUNTIME"
echo "overlay_audit_removal_ok"

# --- Internal overlay (blind batch: ALTCHA/card/Mastodon/cron set,
# bootstrap + both PREVIOUS unset; admin apply-if-present). Overlay
# is installed at this point, audit was removed above, so stacking
# after overlay/patch and before audit is the exercised order.
cat >"$WORK/internal.plain.env" <<'EOF'
ALTCHA_HMAC_KEY=ci-new-altcha-hmac-key-0123456789abcdef0123456789
CARD_LIVENESS_SECRET=ci-new-card-liveness-secret-0123456789abcdef0123
MASTODON_STATE_SECRET=ci-new-mastodon-state-secret-0123456789abcdef01
CRON_SECRET=ci-new-cron-secret-0123456789abcdef0123456789abcd
ADMIN_BOOTSTRAP_TOKEN=
ALTCHA_HMAC_KEY_PREVIOUS=
MASTODON_STATE_SECRET_PREVIOUS=
EOF
encrypt_overlay "$WORK/internal.plain.env" "$WORK/internal.env.age"
rm -f "$ROUT_SECRETS_APP_RUNTIME" "$ROUT_SECRETS_ADMIN_RUNTIME" "$ROUT_SECRETS_CRON_RUNTIME"
out=$(python3 scripts/rout-secrets.py --check-overlay-internal "$WORK/internal.env.age")
echo "$out"
case "$out" in
  *"overlay_internal_check_ok"*"set=ALTCHA_HMAC_KEY,CARD_LIVENESS_SECRET,CRON_SECRET,MASTODON_STATE_SECRET"*"unset=ADMIN_BOOTSTRAP_TOKEN,ALTCHA_HMAC_KEY_PREVIOUS,MASTODON_STATE_SECRET_PREVIOUS"*"admin_altcha=replaced"*"admin_bootstrap=removed"*"cron=derived-from-rout"*) ;;
  *) echo "internal check marker wrong: $out" >&2; exit 1 ;;
esac
case "$out" in
  *ci-new-altcha*|*ci-new-cron*|*ci-old-bootstrap*)
    echo "internal value leaked to stdout" >&2; exit 1 ;;
esac
test ! -e "$ROUT_SECRETS_APP_RUNTIME"
echo "overlay_internal_check_ok"

expect_internal_check_fail() {
  label=$1
  printf 'STALE=1\n' >"$ROUT_SECRETS_APP_RUNTIME"
  chmod 600 "$ROUT_SECRETS_APP_RUNTIME"
  if python3 scripts/rout-secrets.py --check-overlay-internal "$2" >"$WORK/fail.out" 2>"$WORK/fail.err"; then
    echo "internal check unexpectedly succeeded: $label" >&2; exit 1
  fi
  grep -q '^STALE=1$' "$ROUT_SECRETS_APP_RUNTIME"
  if grep -Eq 'ci-new-altcha|ci-new-cron|ci-old-bootstrap' \
      "$WORK/fail.out" "$WORK/fail.err"; then
    echo "secret leaked in internal check failure: $label" >&2; exit 1
  fi
  echo "overlay_internal_check_negative_ok $label"
}
cp "$WORK/internal.plain.env" "$WORK/internal-bad.env"; echo 'DATABASE_URL=ci-extra-must-refuse' >>"$WORK/internal-bad.env"
encrypt_overlay "$WORK/internal-bad.env" "$WORK/internal-bad.age"
expect_internal_check_fail internal-extra-key "$WORK/internal-bad.age"
grep -v '^CRON_SECRET=' "$WORK/internal.plain.env" >"$WORK/internal-bad.env"
encrypt_overlay "$WORK/internal-bad.env" "$WORK/internal-bad.age"
expect_internal_check_fail internal-missing-key "$WORK/internal-bad.age"
grep -v '^ADMIN_BOOTSTRAP_TOKEN=' "$WORK/internal.plain.env" >"$WORK/internal-bad.env"
encrypt_overlay "$WORK/internal-bad.env" "$WORK/internal-bad.age"
expect_internal_check_fail internal-missing-unset-line "$WORK/internal-bad.age"
sed 's/^ADMIN_BOOTSTRAP_TOKEN=.*/ADMIN_BOOTSTRAP_TOKEN=ci-bootstrap-reinstall/' "$WORK/internal.plain.env" >"$WORK/internal-bad.env"
encrypt_overlay "$WORK/internal-bad.env" "$WORK/internal-bad.age"
expect_internal_check_fail internal-bootstrap-nonempty "$WORK/internal-bad.age"
sed 's/^ALTCHA_HMAC_KEY_PREVIOUS=.*/ALTCHA_HMAC_KEY_PREVIOUS=ci-old-altcha-previous-key-0123456789abcdef01/' "$WORK/internal.plain.env" >"$WORK/internal-bad.env"
encrypt_overlay "$WORK/internal-bad.env" "$WORK/internal-bad.age"
expect_internal_check_fail internal-previous-nonempty "$WORK/internal-bad.age"
sed 's/^CARD_LIVENESS_SECRET=.*/CARD_LIVENESS_SECRET=short/' "$WORK/internal.plain.env" >"$WORK/internal-bad.env"
encrypt_overlay "$WORK/internal-bad.env" "$WORK/internal-bad.age"
expect_internal_check_fail internal-too-short "$WORK/internal-bad.age"
sed 's|^MASTODON_STATE_SECRET=.*|MASTODON_STATE_SECRET=ci-new-mastodon+state/secret=0123456789abcdef01|' "$WORK/internal.plain.env" >"$WORK/internal-bad.env"
encrypt_overlay "$WORK/internal-bad.env" "$WORK/internal-bad.age"
expect_internal_check_fail internal-bad-charset "$WORK/internal-bad.age"
cp "$WORK/internal.plain.env" "$WORK/internal-bad.env"; echo 'CI_ADMIN_SENTINEL=ci-attacker-sentinel-value' >>"$WORK/internal-bad.env"
encrypt_overlay "$WORK/internal-bad.env" "$WORK/internal-bad.age"
expect_internal_check_fail internal-admin-touching-key "$WORK/internal-bad.age"
sed 's/^ALTCHA_HMAC_KEY=.*/ALTCHA_HMAC_KEY=ci-old-altcha-hmac-key-0123456789abcdef0123456789/' "$WORK/internal.plain.env" >"$WORK/internal-bad.env"
encrypt_overlay "$WORK/internal-bad.env" "$WORK/internal-bad.age"
expect_internal_check_fail internal-reused-old-value "$WORK/internal-bad.age"
sed 's/^CARD_LIVENESS_SECRET=.*/CARD_LIVENESS_SECRET=ci-new-altcha-hmac-key-0123456789abcdef0123456789/' "$WORK/internal.plain.env" >"$WORK/internal-bad.env"
encrypt_overlay "$WORK/internal-bad.env" "$WORK/internal-bad.age"
expect_internal_check_fail internal-duplicate-values "$WORK/internal-bad.age"
cp "$WORK/internal.plain.env" "$WORK/internal-bad.env"; echo 'SMTP_PASS_AUTH=' >>"$WORK/internal-bad.env"
encrypt_overlay "$WORK/internal-bad.env" "$WORK/internal-bad.age"
expect_internal_check_fail internal-smtp-unset "$WORK/internal-bad.age"

# Installed internal overlay applies at boot stacked on the overlay:
# rout 4 new + bootstrap/PREVIOUS gone, admin ALTCHA replaced +
# bootstrap gone + sentinel byte-unchanged, cron runtime derived
# from the new rout CRON_SECRET (exact value, old value nowhere).
cp "$WORK/internal.env.age" "$WORK/secrets/rout-overlay-internal.env.age"
chmod 600 "$WORK/secrets/rout-overlay-internal.env.age"
out=$(run_ok)
echo "$out"
case "$out" in
  *"internal=rout+admin-apply-if-present"*"admin_altcha=replaced"*"admin_bootstrap=removed"*"cron=derived-from-rout"*) ;;
  *) echo "internal boot marker wrong: $out" >&2; exit 1 ;;
esac
grep -q "^ALTCHA_HMAC_KEY='ci-new-altcha-hmac-key-0123456789abcdef0123456789'\$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^CARD_LIVENESS_SECRET='ci-new-card-liveness-secret-0123456789abcdef0123'\$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^MASTODON_STATE_SECRET='ci-new-mastodon-state-secret-0123456789abcdef01'\$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^CRON_SECRET='ci-new-cron-secret-0123456789abcdef0123456789abcd'\$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^CRON_SECRET='ci-new-cron-secret-0123456789abcdef0123456789abcd'\$" "$ROUT_SECRETS_CRON_RUNTIME"
if grep -Eq '^(ADMIN_BOOTSTRAP_TOKEN|ALTCHA_HMAC_KEY_PREVIOUS|MASTODON_STATE_SECRET_PREVIOUS)=' "$ROUT_SECRETS_APP_RUNTIME"; then
  echo "bootstrap/PREVIOUS survived internal overlay in rout runtime" >&2; exit 1
fi
if grep -Eq 'ci-old-altcha|ci-old-card|ci-old-mastodon|ci-old-bootstrap|ci-cron-' \
    "$ROUT_SECRETS_APP_RUNTIME" "$ROUT_SECRETS_CRON_RUNTIME"; then
  echo "old internal value survived in rout/cron runtime" >&2; exit 1
fi
grep -q "^ALTCHA_HMAC_KEY='ci-new-altcha-hmac-key-0123456789abcdef0123456789'\$" "$ROUT_SECRETS_ADMIN_RUNTIME"
grep -q "^CI_ADMIN_SENTINEL='ci-admin-sentinel-unchanged'\$" "$ROUT_SECRETS_ADMIN_RUNTIME"
if grep -Eq '^(ADMIN_BOOTSTRAP_TOKEN|CARD_LIVENESS_SECRET|MASTODON_STATE_SECRET|CRON_SECRET|ALTCHA_HMAC_KEY_PREVIOUS|MASTODON_STATE_SECRET_PREVIOUS)=' "$ROUT_SECRETS_ADMIN_RUNTIME"; then
  echo "internal overlay leaked a forbidden name into admin runtime" >&2; exit 1
fi
if grep -Eq 'ci-admin-old-altcha|ci-old-bootstrap' "$ROUT_SECRETS_ADMIN_RUNTIME"; then
  echo "old admin internal value survived" >&2; exit 1
fi
echo "overlay_internal_boot_ok"

# Admin apply-if-present, absent case: an admin bundle without
# ALTCHA/bootstrap gains neither key; marker reports absent/absent.
grep -v -e '^ROUT_VAULT_KEK=' -e '^ALTCHA_HMAC_KEY=' \
  -e '^ADMIN_BOOTSTRAP_TOKEN=' "$WORK/rout-admin.plain.env" \
  >"$WORK/admin-absent.env"
encrypt "$WORK/admin-absent.env" "$WORK/secrets/rout-admin.env.sops"
out=$(python3 scripts/rout-secrets.py --check-overlay-internal "$WORK/internal.env.age")
echo "$out"
case "$out" in
  *"admin_altcha=absent"*"admin_bootstrap=absent"*) ;;
  *) echo "internal absent-admin marker wrong: $out" >&2; exit 1 ;;
esac
out=$(run_ok)
echo "$out"
case "$out" in
  *"admin_altcha=absent"*"admin_bootstrap=absent"*) ;;
  *) echo "internal absent-admin boot marker wrong: $out" >&2; exit 1 ;;
esac
if grep -Eq '^(ALTCHA_HMAC_KEY|ADMIN_BOOTSTRAP_TOKEN)=' "$ROUT_SECRETS_ADMIN_RUNTIME"; then
  echo "internal overlay added a key to admin runtime" >&2; exit 1
fi
grep -q "^CI_ADMIN_SENTINEL='ci-admin-sentinel-unchanged'\$" "$ROUT_SECRETS_ADMIN_RUNTIME"
grep -q "^CRON_SECRET='ci-new-cron-secret-0123456789abcdef0123456789abcd'\$" "$ROUT_SECRETS_CRON_RUNTIME"
echo "overlay_internal_admin_absent_ok"
cp "$WORK/rout-admin.env.sops.good" "$WORK/secrets/rout-admin.env.sops"
chmod 600 "$WORK/secrets/rout-admin.env.sops"

# Admin carrying a name this overlay never writes (Mastodon) would
# make the rotation silently incomplete: check and boot refuse.
grep -v '^ROUT_VAULT_KEK=' "$WORK/rout-admin.plain.env" >"$WORK/admin-refuse.env"
echo 'MASTODON_STATE_SECRET=ci-admin-mastodon-must-refuse' >>"$WORK/admin-refuse.env"
encrypt "$WORK/admin-refuse.env" "$WORK/secrets/rout-admin.env.sops"
expect_internal_check_fail internal-admin-mastodon-present "$WORK/internal.env.age"
expect_fail_closed internal-admin-mastodon-present
cp "$WORK/rout-admin.env.sops.good" "$WORK/secrets/rout-admin.env.sops"
chmod 600 "$WORK/secrets/rout-admin.env.sops"

# Installed internal overlay mode/symlink refused like the others.
chmod 644 "$WORK/secrets/rout-overlay-internal.env.age"
expect_fail_closed internal-mode-too-wide
chmod 600 "$WORK/secrets/rout-overlay-internal.env.age"
mv "$WORK/secrets/rout-overlay-internal.env.age" "$WORK/internal.env.age.installed"
ln -s "$WORK/internal.env.age" "$WORK/secrets/rout-overlay-internal.env.age"
expect_fail_closed internal-symlink
rm "$WORK/secrets/rout-overlay-internal.env.age"
mv "$WORK/internal.env.age.installed" "$WORK/secrets/rout-overlay-internal.env.age"
chmod 600 "$WORK/secrets/rout-overlay-internal.env.age"
out=$(run_ok)
echo "$out"
grep -q "^CRON_SECRET='ci-new-cron-secret-0123456789abcdef0123456789abcd'\$" "$ROUT_SECRETS_CRON_RUNTIME"
echo "overlay_internal_installed_negative_ok"

# Removal (rout_overlay_internal:null semantics): bundle values
# return in rout+admin, including bootstrap/PREVIOUS -- the
# emergency-brake rollback, after which re-rotation is required.
rm "$WORK/secrets/rout-overlay-internal.env.age"
out=$(run_ok)
echo "$out"
grep -q "^ALTCHA_HMAC_KEY='ci-old-altcha-hmac-key-0123456789abcdef0123456789'\$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^ADMIN_BOOTSTRAP_TOKEN='ci-old-bootstrap-token-rout'\$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^ALTCHA_HMAC_KEY_PREVIOUS='ci-old-altcha-previous-key-0123456789abcdef01'\$" "$ROUT_SECRETS_APP_RUNTIME"
grep -q "^ALTCHA_HMAC_KEY='ci-admin-old-altcha-key-0123456789abcdef01234'\$" "$ROUT_SECRETS_ADMIN_RUNTIME"
grep -q "^ADMIN_BOOTSTRAP_TOKEN='ci-old-bootstrap-token-admin'\$" "$ROUT_SECRETS_ADMIN_RUNTIME"
grep -q "^CI_ADMIN_SENTINEL='ci-admin-sentinel-unchanged'\$" "$ROUT_SECRETS_ADMIN_RUNTIME"
if grep -Eq 'ci-new-altcha|ci-new-cron' \
    "$ROUT_SECRETS_APP_RUNTIME" "$ROUT_SECRETS_ADMIN_RUNTIME" "$ROUT_SECRETS_CRON_RUNTIME"; then
  echo "new internal value survived internal overlay removal" >&2; exit 1
fi
echo "overlay_internal_removal_ok"

# Installed bad overlay fails closed at boot (runtime removed).
cp "$WORK/overlay.plain.env" "$WORK/overlay-bad.env"; echo 'READYZ_TOKEN=evil' >>"$WORK/overlay-bad.env"
encrypt_overlay "$WORK/overlay-bad.env" "$WORK/secrets/rout-overlay.env.age"
expect_fail_closed overlay-installed-unknown-key
chmod 644 "$WORK/secrets/rout-overlay.env.age"
expect_fail_closed overlay-mode-too-wide
rm "$WORK/secrets/rout-overlay.env.age"
ln -s "$WORK/overlay.env.age" "$WORK/secrets/rout-overlay.env.age"
expect_fail_closed overlay-symlink
rm "$WORK/secrets/rout-overlay.env.age"
restore_good

# Recovery after every negative: good ciphertext decrypts again.
if [ "$(df -T "$WORK" | awk 'NR==2 {print $2}')" != "tmpfs" ]; then
  export ROUT_SECRETS_ALLOW_NON_TMPFS=1
fi
run_ok
echo "secrets_ci_ok"
