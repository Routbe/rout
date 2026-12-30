#!/bin/sh
# Owner ceremony: clearsign security.txt. Fails closed without owner key.
# Never fabricates a signature. ROUT / Delplanche.
set -eu
cd "$(dirname "$0")/.."
: "${ROUT_SECURITY_TXT_KEY_ID:?BLOCKED: set ROUT_SECURITY_TXT_KEY_ID to the owner key id/fingerprint first}"
for d in dist/routmail-eu dist/docs-rout-be; do
  f="$d/.well-known/security.txt"
  gpg --batch --yes --armor --clearsign --local-user "$ROUT_SECURITY_TXT_KEY_ID" --output "$f.asc" "$f"
  gpg --verify "$f.asc"
  # signed body must be byte-identical to the unsigned canonical file
  python3 - "$f" "$f.asc" << 'PY'
import sys
plain = open(sys.argv[1], 'rb').read()
asc = open(sys.argv[2], 'rb').read().decode()
body = asc.split('\n\n', 1)[1].split('\n-----BEGIN PGP SIGNATURE-----')[0]
body = body.replace('\n- ', '\n').encode() + b'\n'
assert body == plain, 'clearsigned body differs from canonical security.txt'
print('clearsign body byte-identical:', sys.argv[1])
PY
done
echo "PASS clearsigned both origins; publish .asc beside security.txt and update security-status.json"
