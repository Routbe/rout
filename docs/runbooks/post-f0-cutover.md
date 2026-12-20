# Post-F0 cutover runbook

Verification only. Nothing in this runbook mutates production, DNS or
Vercel; every mutation step elsewhere needs its own explicit akkoord.
The machine is `scripts/post-f0-verify/` (stdlib Python, read-only).
Exit codes everywhere: `0` pass, `1` fail, `2` incomplete. Incomplete
is a stop, not a pass.

## 0. Preconditions

- F0 soak ended with its end report; merge train landed per its own
  order; each generation deployed and rolled back cleanly at least once.
- Names-only Vercel export exists (165 unique names). Export names
  only: never values, never screenshots of values. A file containing
  `NAME=value` lines is rejected by the checker on purpose.

## 1. Env-names diff (before any rotation)

```sh
python3 scripts/post-f0-verify/env_names_diff.py \
  --vercel-names <vercel-names-only.txt> \
  --inventory docs/env-inventory.json \
  --expected-count 165 --strict-stale
```

Pass means: all 165 names classified in the inventory, every secret
has a real rotation class (`generate-new-at-cutover`, `provider-rotate`,
`split-custody-transfer-never-blind-rotate`, or the decide-first
relogin class), `dead-remove`/`alias-deprecated`/`platform-never-carry`
are `remove-at-cutover`. Known finding at writing time: the inventory
marks `DATABASE_AUTH_URL`/`DATABASE_SYSTEM_URL` as class `secret` with
rotation `recreate-config`; if they appear in the export this check
fails until the inventory classifies them as recreated database
credentials, not copied config. Rotation itself then follows the
rotation classes, in that order: split-custody first (never blind),
provider-rotate, generate-new, remove. Vercel projects/domains/Git
integration are deleted only after rotation is proven, never before.

## 2. DNS / WebPKI (after DNS cleanup)

```sh
python3 scripts/post-f0-verify/dns_webpki_check.py --zone rout.be
```

Pass means: random probe label under the zone is NXDOMAIN/NODATA
(wildcard gone, so nothing silently lands on a vendor edge), CAA
`issue` and `issuewild` both pin `accounturi` and
`validationmethods=dns-01`, `u.rout.be`/`r.rout.be` answer 301 to the
own edge, `_atproto` TXT and `/.well-known/atproto-did` (200) agree,
DS + DNSKEY exist with AD=1 from every configured resolver, and TLS
on apex/`www`/`u`/`r` validates with SAN coverage and >14 days left.
Prefer an own validating resolver via `--doh-url` (repeatable); the
public DoH defaults are a cross-check, not a root of trust.

## 3. Post-deploy smoke (after each generation)

Collect evidence read-only, then verify:

```sh
# on the host, read-only:
systemctl show 'rout-cron-*.timer' -p Id,NextElapseUSecRealtime > timers.txt
# names-only per host (never values), plus optional sha256 fingerprints
# of Brevo/Scaleway key material computed where the keys live.
python3 scripts/post-f0-verify/post_deploy_smoke.py \
  --health-url https://rout.be/api/healthz \
  --health-url https://rout.dlp.li/api/healthz \
  --timers-file timers.txt \
  --totp-statuses-file totp-statuses.json \
  --rout-env-names rout-names.txt --admin-env-names admin-names.txt \
  --fingerprints-file fingerprints.json \
  --bundle-dir <public-bundle-dir>
```

Pass means: health 200 on both hosts with no vendor headers, recorded
test-account TOTP evidence shows attempts 1-5 rejected and attempt 6
locked (429/423) with no success, exactly the 15 `rout-cron-*.timer`
units each with a future `NextElapse`, 0 admin markers in the public
bundle, `BREVO_API_KEY` only on rout with a distinct scoped
`BREVO_ADMIN_API_KEY` on admin (fingerprints differ), no shared
Scaleway key names between hosts, and 0 vendor references anywhere.
The smoke script never logs in itself; TOTP evidence comes from the
test-account harness run, recorded as a JSON status list.

## 4. Stop conditions

Any `FAIL` or `INCOMPLETE` stops the cutover step it belongs to.
Do not weaken a check to go green: fix the system or the inventory,
with the failing output attached to the change. Re-run the full
machine after every fix; partial re-runs hide regressions.
