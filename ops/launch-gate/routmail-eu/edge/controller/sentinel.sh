#!/usr/bin/env bash
# ROUT / Delplanche — post-launch sentinel: header + DNS assertions.
# Live mode uses curl/dig (read-only). --fixture-dir reads saved
# apex.headers/www.headers/u.headers/og.headers/dns.txt for offline tests.
# Exit 0 + "SENTINEL PASS" only when every assertion holds.
set -u

DOMAIN="routmail.eu"
FIXTURE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --fixture-dir) FIXTURE="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

FAIL=0
check() { # name, condition-result(0/1)
  if [ "$2" -eq 0 ]; then echo "sentinel PASS $1"; else echo "sentinel FAIL $1"; FAIL=1; fi
}
has() { printf '%s' "$1" | grep -qi -- "$2"; }

if [ -n "$FIXTURE" ]; then
  APEX="$(cat "$FIXTURE/apex.headers")"
  WWW="$(cat "$FIXTURE/www.headers")"
  U="$(cat "$FIXTURE/u.headers")"
  OG="$(cat "$FIXTURE/og.headers")"
  DNS="$(cat "$FIXTURE/dns.txt")"
else
  command -v curl >/dev/null || { echo "SENTINEL BLOCKED curl absent"; exit 3; }
  command -v dig >/dev/null || { echo "SENTINEL BLOCKED dig absent"; exit 3; }
  APEX="$(curl -sI --max-time 10 "https://$DOMAIN/" || true)"
  WWW="$(curl -sI --max-time 10 "https://www.$DOMAIN/" || true)"
  U="$(curl -sI --max-time 10 "https://u.$DOMAIN/" || true)"
  OG="$(curl -sI --max-time 10 "https://$DOMAIN/og/default.png" || true)"
  DNS="$(dig +short MX "$DOMAIN"; dig +short TXT "$DOMAIN"; dig +short TXT "_dmarc.$DOMAIN")"
fi

has "$APEX" "^HTTP/[0-9.]* 200"; check "apex-200" $?
has "$APEX" "strict-transport-security:.*max-age=63072000"; check "apex-hsts" $?
has "$APEX" "content-security-policy:.*default-src 'none'"; check "apex-csp" $?
has "$APEX" "cross-origin-resource-policy: same-origin"; check "apex-corp-same-origin" $?
has "$OG" "cross-origin-resource-policy: cross-origin"; check "og-corp-cross-origin" $?
if has "$APEX" "^server:"; then check "apex-no-server-header" 1; else check "apex-no-server-header" 0; fi
if has "$APEX" "^set-cookie:"; then check "apex-no-cookie" 1; else check "apex-no-cookie" 0; fi
has "$WWW" "^HTTP/[0-9.]* 308"; check "www-308" $?
has "$WWW" "location: https://$DOMAIN"; check "www-location-apex" $?
has "$WWW" "strict-transport-security:"; check "www-hsts-on-308" $?
has "$U" "^HTTP/[0-9.]* 200"; check "u-200" $?
has "$DNS" "0 \."; check "dns-null-mx" $?
has "$DNS" "v=spf1 -all"; check "dns-spf-minus-all" $?
has "$DNS" "v=DMARC1; p=reject"; check "dns-dmarc-reject" $?

if [ "$FAIL" -eq 0 ]; then echo "SENTINEL PASS $DOMAIN"; else echo "SENTINEL FAIL $DOMAIN"; fi
exit "$FAIL"
