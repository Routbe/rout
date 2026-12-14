#!/usr/bin/env python3
"""Verify secret rotation by env NAME only. Values are never printed.

Phase 5: old-admin inventory is exactly the 28 manifest names, the new
admin surface carries no forbidden name, shared public/admin names are
reported as rotation-required at cutover.
Phase 6A: additionally every Brevo name is gone, the Infomaniak SMTP
name set is complete and MAIL_PROVIDER is a plain provider name.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
MANIFEST = Path(__file__).resolve().parent.parent / "secrets" / "rotation-manifest.json"


def read_names(path: str) -> tuple[set[str], list[str]]:
    names: set[str] = set()
    errors: list[str] = []
    for lineno, raw in enumerate(Path(path).read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            name, _, value = line.partition("=")
            if value.strip() not in ("", "<redacted>", "***"):
                errors.append(f"{path}:{lineno}: value present for a name-only input (value not printed)")
                continue
            line = name.strip()
        if not NAME_RE.match(line):
            errors.append(f"{path}:{lineno}: not an env name")
            continue
        names.add(line)
    return names, errors


def evaluate(manifest: dict, phase: str, old_admin: set[str] | None,
             new_admin: set[str], public: set[str],
             mail_provider_value: str | None, mx_verified: bool) -> tuple[list[str], list[str]]:
    failures: list[str] = []
    notes: list[str] = []
    sensitive = set(manifest["old_admin_sensitive_rotate_revoke"])
    config = set(manifest["old_admin_config_delete_copy"])
    all_28 = sensitive | config
    if len(all_28) != 28:
        failures.append(f"manifest must list exactly 28 old-admin names, found {len(all_28)}")

    if old_admin is not None:
        missing = sorted(all_28 - old_admin)
        extra = sorted(old_admin - all_28)
        if missing:
            failures.append(f"old-admin inventory misses manifest names: {', '.join(missing)}")
        if extra:
            failures.append(f"old-admin inventory has unlisted names (classify before cutover): {', '.join(extra)}")

    forbidden = sorted(set(manifest["forbidden_on_new_admin"]) & new_admin)
    if forbidden:
        failures.append(f"forbidden names present on new admin surface: {', '.join(forbidden)}")

    shared = sorted(public & new_admin)
    if shared:
        notes.append("shared public/admin copies, rotate at cutover: " + ", ".join(shared))
    kek_shared = sorted(set(manifest["kek_class_split_custody"]) & (public | new_admin))
    if kek_shared:
        notes.append("KEK-class names present (split-custody re-wrap ceremony, never blind rotate): "
                     + ", ".join(kek_shared))

    if phase == "phase6a":
        mail = manifest["phase6a_mail_unification"]
        brevo_left = sorted(set(mail["remove_brevo_names"]) & (public | new_admin))
        if brevo_left:
            failures.append(f"Brevo names still present after 6A unification: {', '.join(brevo_left)}")
        required = set(mail["infomaniak_smtp_names_required"])
        missing_smtp = sorted(required - public)
        if missing_smtp:
            failures.append(f"Infomaniak SMTP names missing on public surface: {', '.join(missing_smtp)}")
        if mail_provider_value is None:
            failures.append("phase6a requires --mail-provider-value-file (shape-checked, never printed)")
        else:
            value = mail_provider_value.strip()
            allowed = set(mail["mail_provider_allowed_plain_values"])
            if value not in allowed:
                failures.append(
                    "MAIL_PROVIDER is not a plain allowed provider name "
                    f"(length class: {'anomalous-long' if len(value) > 32 else 'short-unknown'}; value not printed)"
                )
        if not mx_verified:
            failures.append("phase6a requires --mx-verified after ROUT_FORWARD_EMAIL_DOMAIN MX leaves Brevo inbound")
        notes.append("manual: revoke the Brevo API key at the provider; names alone cannot prove it")
    return failures, notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=["phase5", "phase6a"], required=True)
    parser.add_argument("--old-admin-names")
    parser.add_argument("--new-admin-names", required=True)
    parser.add_argument("--public-names", required=True)
    parser.add_argument("--mail-provider-value-file")
    parser.add_argument("--mx-verified", action="store_true")
    parser.add_argument("--manifest", default=str(MANIFEST))
    args = parser.parse_args(argv)

    manifest = json.loads(Path(args.manifest).read_text())
    errors: list[str] = []
    old_admin = None
    if args.old_admin_names:
        old_admin, errs = read_names(args.old_admin_names)
        errors += errs
    new_admin, errs = read_names(args.new_admin_names)
    errors += errs
    public, errs = read_names(args.public_names)
    errors += errs
    value = None
    if args.mail_provider_value_file:
        value = Path(args.mail_provider_value_file).read_text()
    failures, notes = evaluate(manifest, args.phase, old_admin, new_admin, public, value, args.mx_verified)
    failures = errors + failures
    for note in notes:
        print(f"NOTE {note}")
    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print(f"PASS secret-rotation {args.phase}: 28 old-admin names accounted for, "
          "no forbidden name on new admin" + (", Brevo names gone, Infomaniak SMTP set complete" if args.phase == "phase6a" else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
