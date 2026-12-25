# post-f0-verify

Read-only verification machine for the post-F0 cutover. Python 3 stdlib
only, no dependencies, no writes, no logins, no secret values anywhere:
inputs are names, DNS answers, HTTP statuses, timer listings and
optional sha256 fingerprints of key material.

| Script | Verifies |
| --- | --- |
| `env_names_diff.py` | 165-name Vercel names-only export vs `docs/env-inventory.json`: every name classified, rotation class legal for its class, secrets never `recreate-config`, duplicates and value-bearing lines rejected |
| `dns_webpki_check.py` | wildcard gone (random probe label NXDOMAIN/NODATA), CAA `accounturi` + `validationmethods=dns-01` on issue/issuewild, `u`/`r` 301 to own edge, atproto TXT + well-known 200 and equal, DNSSEC DS/DNSKEY + AD on every resolver, TLS >= 1.2, SAN, >14d validity |
| `post_deploy_smoke.py` | health 200 both hosts, recorded TOTP evidence (1-5 rejected, 6th locked 429/423, no success), exactly 15 `rout-cron-*.timer` with future `NextElapse`, 0 admin markers in public bundle, Brevo/Scaleway name+fingerprint separation, 0 vendor references |

Exit codes: `0` pass, `1` fail, `2` incomplete (missing evidence is
never a pass). CI runs the fixture suite in
`test_post_f0_verify.py`, including a negative fixture per check that
must fail. Live runs are documented in
`docs/runbooks/post-f0-cutover.md`.

Honest limits: DNSSEC AD is only as trustworthy as the configured
validating resolver (prefer an own resolver; the defaults are public
DoH). Name separation does not prove value separation without the
fingerprint file. The TOTP check verifies recorded evidence from a
test-account run; this script deliberately never attempts a login.
