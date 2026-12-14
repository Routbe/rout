#!/usr/bin/env bash
# Sovereign Git mirror: push main + tags to the European Forgejo mirror
# and prove the remote head equals the local head. Dry-run by default.
#
# Execute requires ALL of: MIRROR_EXECUTE=1, MIRROR_REMOTE_URL on the
# MIRROR_ALLOWED_HOSTS allowlist, and MIRROR_SIGNING_KEY (SSH private
# key file) to sign the bundle checksum. Pushes are never forced;
# a diverged mirror fails loudly instead of being overwritten.
set -euo pipefail

remote_url="${MIRROR_REMOTE_URL:-}"
allowed_hosts="${MIRROR_ALLOWED_HOSTS:-}"
execute="${MIRROR_EXECUTE:-0}"
signing_key="${MIRROR_SIGNING_KEY:-}"
workdir="${MIRROR_WORKDIR:-$(mktemp -d)}"
mkdir -p "$workdir"

fail() { echo "sovereign-mirror: $*" >&2; exit 1; }

head_sha="$(git rev-parse HEAD)"
echo "local HEAD: $head_sha"

# Signed bundle of the exact history being mirrored (offline-verifiable).
bundle="$workdir/rout-$head_sha.bundle"
git bundle create "$bundle" HEAD --branches --tags >/dev/null
git bundle verify "$bundle" >/dev/null
(cd "$workdir" && sha256sum "$(basename "$bundle")" > "$(basename "$bundle").sha256")
echo "bundle: $bundle"
cat "$bundle.sha256"

if [ "$execute" != "1" ]; then
  echo "dry-run: no remote contacted, nothing pushed (set MIRROR_EXECUTE=1 to mirror)"
  exit 0
fi

[ -n "$remote_url" ] || fail "MIRROR_REMOTE_URL is required to execute"
[ -n "$allowed_hosts" ] || fail "MIRROR_ALLOWED_HOSTS allowlist is required to execute"
[ -n "$signing_key" ] && [ -f "$signing_key" ] || fail "MIRROR_SIGNING_KEY file is required to execute (signed mirror)"

# Extract host from https://host/... or git@host:... and allowlist it.
host="$(printf '%s' "$remote_url" | sed -E 's#^(https://|git@)([^/:]+).*#\2#')"
case " $allowed_hosts " in
  *" $host "*) ;;
  *) fail "mirror host '$host' is not on the allowlist" ;;
esac
case "$remote_url" in
  https://*|git@*) ;;
  *) fail "mirror remote must be https:// or git@" ;;
esac

# Sign the bundle checksum with the mirror signing key (SSH signatures).
ssh-keygen -Y sign -f "$signing_key" -n rout-mirror "$bundle.sha256" >/dev/null
echo "signed: $bundle.sha256.sig"

# Non-force push of main + tags; divergence is an error, never overwritten.
git push "$remote_url" "HEAD:refs/heads/main" "refs/tags/*:refs/tags/*"

remote_head="$(git ls-remote "$remote_url" refs/heads/main | awk '{print $1}')"
[ "$remote_head" = "$head_sha" ] || fail "mirror head $remote_head != local $head_sha"
echo "mirror verified: $remote_url main == $head_sha"
