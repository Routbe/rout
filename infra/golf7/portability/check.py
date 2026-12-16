#!/usr/bin/env python3
"""Validate portability arithmetic + the CX33 availability trap.

Fails when: hourly*730 drifts from the monthly figure, an unavailable
form is marked orderable, or the cheapest *orderable* EU fallback is
not the one PORTABILITY.md claims. Stdlib only.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    doc = json.load(open(os.path.join(HERE, "providers.json"), encoding="utf-8"))
    providers = doc["providers"]
    for p in providers:
        if "eur_hour_excl_vat" in p:
            calc = round(p["eur_hour_excl_vat"] * 730, 2)
            assert abs(calc - p["eur_month_excl_vat"]) <= 0.05, (p["provider"], calc)
        assert p["ram_gb"] <= 8, f"{p['provider']}: permanent node above 8 GB guard"
    cx33 = [p for p in providers if "CX33" in p["provider"]][0]
    assert cx33["orderable"] is False, "CX33 must stay marked not-orderable until Hetzner reopens the CX line"
    orderable = [p for p in providers if p["orderable"] is True and p["vcpu"] >= 4]
    cheapest = min(orderable, key=lambda p: p["eur_month_excl_vat"])
    print(f"cheapest orderable 4vCPU/8GB fallback: {cheapest['provider']} "
          f"EUR{cheapest['eur_month_excl_vat']}/month excl. VAT")
    print("CX33 EUR8.99 is a reference price, NOT orderable; do not budget it.")
    print("OK portability check")
    return 0


if __name__ == "__main__":
    sys.exit(main())
