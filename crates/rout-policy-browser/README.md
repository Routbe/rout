# rout-policy-browser

ROUT / Delplanche. MPL-2.0.

Canonical signed policy object (ROUT-POLICY-V1) plus browser-armour
reference checks (`check_set_cookie` and friends), as its own crate so
cookie armour does not enter the policy-signing TCB of
`rout-policy-v2` (#369).

Cookie policy is stricter than RFC 6265 by design: control bytes/CRLF
rejected anywhere, strict token name + cookie-octet value, duplicate
attributes rejected, any `Domain` attribute rejected (cookie tossing),
session cookies must carry exact-case `__Host-`/`__Secure-` prefixes,
unknown attributes rejected. Non-session preference cookies without
`Domain` still pass.

Draft only: no production wiring. Red-team corpus cookie suite 41/41
against this crate (see Draft PR body).
