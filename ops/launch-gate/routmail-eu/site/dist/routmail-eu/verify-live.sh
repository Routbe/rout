#!/bin/sh
# Verify a deployed routmail.eu against this dist MANIFEST. Read-only.
# Usage: ./verify-live.sh [base-url]   (default https://routmail.eu)
set -eu
BASE="${1:-https://routmail.eu}"
DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
fail=0
while read -r hash path; do
  case "$path" in *.br|*.gz) continue;; esac
  tmp="$(mktemp)"
  if curl -fsS "$BASE/$path" -o "$tmp"; then
    got="$(sha256sum "$tmp" | cut -d' ' -f1)"
    if [ "$got" = "$hash" ]; then echo "OK   $path"; else echo "DIFF $path live=$got dist=$hash"; fail=1; fi
  else echo "MISS $path"; fail=1; fi
  rm -f "$tmp"
done < "$DIR/MANIFEST.sha256"
exit "$fail"
