#!/usr/bin/env python3
"""Post-F0 post-deploy smoke. Read-only: this script never logs in,
never attempts TOTP, and never mutates anything. It verifies evidence
recorded by the deploy/test harness plus live GETs and local files.

Checks, fail-closed (missing evidence = INCOMPLETE, never PASS):
  * health/readiness GETs return 200 on both hosts
  * TOTP lockout evidence: attempts 1-5 rejected, attempt 6 locked
    (429/423), no success anywhere in the recorded sequence
  * exactly the 15 rout-cron-*.timer units, each NextElapse in future
  * 0 admin markers in the public bundle
  * Brevo/Scaleway separation: distinct env names per host, and when
    sha256 fingerprints are supplied they must differ (values never read)
  * 0 vendor (Vercel) references in bundle, headers, or bodies

Exit 0 pass / 1 fail / 2 incomplete.
"""
import argparse
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone

EXPECTED_TIMERS = [
    "rout-cron-attestation-sweep.timer", "rout-cron-audit-checkpoint.timer",
    "rout-cron-availability.timer", "rout-cron-check-dns.timer",
    "rout-cron-cleanup-assets.timer", "rout-cron-deliver-webhooks.timer",
    "rout-cron-purge-accounts.timer", "rout-cron-purge-agent-workspaces.timer",
    "rout-cron-purge-altcha.timer", "rout-cron-purge-shared-files.timer",
    "rout-cron-scan-transfers.timer", "rout-cron-secureshield-billing.timer",
    "rout-cron-sunset-scrubber.timer", "rout-cron-sync-followers.timer",
    "rout-cron-sync-socials.timer",
]
DEFAULT_ADMIN_MARKERS = [
    "ADMIN_BOOTSTRAP_TOKEN", "ROUT_VAULT_KEK", "rout-admin",
    "admin.functions", "AdminTrustReviews", "BREVO_ADMIN_API_KEY",
]
VENDOR_REFS = ["vercel.app", "vercel-dns.com", "x-vercel", "VERCEL_"]


def parse_timers_text(text):
    """Parse `systemctl show -p Id,NextElapseUSecRealtime` blocks or
    `systemctl list-timers` lines into {unit: next_elapse_str}."""
    timers = {}
    unit = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Id="):
            unit = line[3:]
        elif line.startswith("NextElapseUSecRealtime=") and unit:
            timers[unit] = line.split("=", 1)[1]
            unit = None
        else:
            match = re.search(r"(rout-cron-[a-z0-9-]+\.timer)\b", line)
            if match and "list-timers" not in line:
                # list-timers columns: NEXT LEFT LAST PASSED UNIT ACTIVATES
                timers.setdefault(match.group(1), line.split()[0]
                                  if not line.startswith(("NEXT", "-")) else "")
    return timers


def parse_elapse(value, now):
    if value in (None, "", "n/a", "0"):
        return None
    if isinstance(value, (int, float)):  # epoch seconds
        return datetime.fromtimestamp(value, tz=timezone.utc)
    text = str(value).replace("UTC", "").strip()
    for fmt in ("%a %Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S%z",
                "%Y-%m-%dT%H:%M:%S"):
        try:
            parsed = datetime.strptime(text, fmt)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def scan_bundle(bundle_dir, markers):
    """Return {marker: [files]} for markers and vendor refs."""
    hits = {}
    for root, _dirs, files in os.walk(bundle_dir):
        for name in files:
            path = os.path.join(root, name)
            try:
                text = open(path, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            for marker in markers:
                if marker in text:
                    hits.setdefault(marker, []).append(path)
    return hits


def evaluate(ev, now, bundle_hits=None):
    failures, incomplete = [], []

    def check(cond, msg):
        if not cond:
            failures.append(msg)

    http = ev.get("http")
    if not http:
        incomplete.append("no http evidence (health/readiness GETs)")
    else:
        for url, resp in sorted(http.items()):
            check(resp.get("status") == 200,
                  f"{url} expected 200, got {resp.get('status')}")
            blob = json.dumps(resp.get("headers", {})) + resp.get("body", "")
            for ref in VENDOR_REFS:
                check(ref not in blob, f"vendor reference {ref} in response {url}")

    totp = ev.get("totp_statuses")
    if not totp:
        incomplete.append("no TOTP lockout evidence (recorded test-account run)")
    else:
        check(len(totp) >= 6,
              f"TOTP evidence needs >5 attempts, got {len(totp)}")
        check(all(s in (401, 403) for s in totp[:5]),
              f"TOTP attempts 1-5 must be rejected, got {totp[:5]}")
        check(len(totp) >= 6 and totp[5] in (429, 423),
              f"TOTP attempt 6 must be locked (429/423), got {totp[5:6]}")
        check(200 not in totp, "TOTP sequence contains a success")

    timers = ev.get("timers")
    if timers is None:
        incomplete.append("no timer evidence (systemctl list-timers/show)")
    else:
        if isinstance(timers, list):
            timers = {t["unit"]: t.get("next_elapse") for t in timers}
        check(sorted(timers) == sorted(EXPECTED_TIMERS),
              f"expected exactly the 15 rout-cron timers, got {sorted(timers)}")
        for unit in EXPECTED_TIMERS:
            if unit in timers:
                elapse = parse_elapse(timers[unit], now)
                check(elapse is not None and elapse > now,
                      f"{unit} NextElapse not in future: {timers[unit]!r}")

    if bundle_hits is None:
        incomplete.append("no public bundle scan (--bundle-dir)")
    else:
        for marker, files in sorted(bundle_hits.items()):
            kind = "vendor reference" if marker in VENDOR_REFS else "admin marker"
            failures.append(f"{kind} {marker!r} in public bundle: {files}")

    env_names = ev.get("env_names")
    if not env_names or "rout" not in env_names or "admin" not in env_names:
        incomplete.append("no per-host env-names evidence (rout + admin)")
    else:
        rout, admin = set(env_names["rout"]), set(env_names["admin"])
        check("BREVO_API_KEY" in rout and "BREVO_API_KEY" not in admin,
              "Brevo: BREVO_API_KEY must exist on rout only, not shared with admin")
        check("BREVO_ADMIN_API_KEY" in admin and "BREVO_ADMIN_API_KEY" not in rout,
              "Brevo: admin needs its own scoped BREVO_ADMIN_API_KEY")
        for name in ("SCALEWAY_ACCESS_KEY", "SCALEWAY_SECRET_KEY"):
            check(not (name in rout and name in admin),
                  f"Scaleway: {name} shared between rout and admin")
        fingerprints = ev.get("fingerprints", {})
        pairs = [("BREVO_API_KEY", "BREVO_ADMIN_API_KEY"),
                 ("SCALEWAY_ACCESS_KEY", "SCALEWAY_ADMIN_ACCESS_KEY"),
                 ("SCALEWAY_SECRET_KEY", "SCALEWAY_ADMIN_SECRET_KEY")]
        for left, right in pairs:
            if left in fingerprints and right in fingerprints:
                check(fingerprints[left] != fingerprints[right],
                      f"{left} and {right} have identical fingerprints (shared key)")
    return failures, incomplete


def live_http(url):
    req = urllib.request.Request(url, headers={"User-Agent": "rout-post-f0-verify"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return {"status": resp.status,
                    "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "body": resp.read(4096).decode(errors="replace")}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code,
                "headers": {k.lower(): v for k, v in exc.headers.items()},
                "body": exc.read(4096).decode(errors="replace")}


def load_names(path):
    return [line.strip() for line in open(path, encoding="utf-8")
            if line.strip() and not line.startswith("#")]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fixture", help="offline evidence JSON (CI mode)")
    ap.add_argument("--bundle-dir", help="public bundle directory to scan")
    ap.add_argument("--markers-file", help="extra admin markers, one per line")
    ap.add_argument("--health-url", action="append", default=[],
                    help="live health/readiness URL, repeatable")
    ap.add_argument("--timers-file",
                    help="captured systemctl show/list-timers output")
    ap.add_argument("--totp-statuses-file",
                    help="JSON list of recorded TOTP attempt statuses")
    ap.add_argument("--rout-env-names", help="names-only file for rout host")
    ap.add_argument("--admin-env-names", help="names-only file for admin host")
    ap.add_argument("--fingerprints-file",
                    help="JSON {NAME: sha256hex} of key material, never values")
    ap.add_argument("--now", help="ISO timestamp override (fixtures)")
    args = ap.parse_args(argv)
    now = (datetime.fromisoformat(args.now) if args.now
           else datetime.now(timezone.utc))
    try:
        ev = json.load(open(args.fixture, encoding="utf-8")) if args.fixture else {}
        if args.health_url:
            ev["http"] = {url: live_http(url) for url in args.health_url}
        if args.timers_file:
            ev["timers"] = parse_timers_text(
                open(args.timers_file, encoding="utf-8").read())
        if args.totp_statuses_file:
            ev["totp_statuses"] = json.load(
                open(args.totp_statuses_file, encoding="utf-8"))
        if args.rout_env_names or args.admin_env_names:
            ev["env_names"] = {
                "rout": load_names(args.rout_env_names) if args.rout_env_names else [],
                "admin": load_names(args.admin_env_names) if args.admin_env_names else [],
            }
        if args.fingerprints_file:
            ev["fingerprints"] = json.load(
                open(args.fingerprints_file, encoding="utf-8"))
        markers = list(DEFAULT_ADMIN_MARKERS) + VENDOR_REFS
        if args.markers_file:
            markers += load_names(args.markers_file)
        bundle_dir = args.bundle_dir or ev.pop("bundle_dir", None)
        bundle_hits = scan_bundle(bundle_dir, markers) if bundle_dir else None
    except (OSError, ValueError, KeyError) as exc:
        print(f"INCOMPLETE: {exc}")
        return 2
    failures, incomplete = evaluate(ev, now, bundle_hits)
    for item in incomplete:
        print(f"INCOMPLETE: {item}")
    for failure in failures:
        print(f"FAIL: {failure}")
    if failures:
        print("RESULT: FAIL")
        return 1
    if incomplete:
        print("RESULT: INCOMPLETE")
        return 2
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
