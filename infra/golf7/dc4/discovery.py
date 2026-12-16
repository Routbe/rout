#!/usr/bin/env python3
"""dc4-a read-only discovery -> tfvars + decision matrix (Golf 7).

Two input modes, never mixed:
  --fixture-dir DIR   Parse labelled FIXTURE/MOCK API responses from DIR.
                      Output is stamped source=fixture and must never be
                      read as live dc4-a truth.
  --live              Run an allowlist of read-only `openstack ... -f json`
                      commands (GET-equivalent list/show only). Refuses
                      every other subcommand before it can execute.
                      Requires a working credential route + Level 2 /
                      dc4-a answers + operator akkoord; this script does
                      not create, modify or delete anything and spends
                      EUR0 (list/show calls only).

Outputs (written only where --out-dir points):
  dc4-discovery.json      redacted raw sections + provenance stamp
  dc4.auto.tfvars.json    variables the exit-f/staging environments can
                          consume after human review (never auto-applied)
  DECISION-MATRIX.md      per open dc4-a question: what the API proved,
                          what remains ticket/staging evidence (GAP)

Redaction: any key matching token|secret|password|credential is dropped
recursively, and project/account/user IDs are replaced with REDACTED.
"""
import argparse
import json
import os
import re
import subprocess
import sys

# Read-only allowlist. Anything not exactly prefixed by one of these
# tuples is refused before execution. No create/delete/set/add/remove.
ALLOWED = [
    ("flavor", "list"), ("flavor", "show"),
    ("image", "list"), ("image", "show"),
    ("network", "list"), ("subnet", "list"),
    ("security", "group", "list"), ("floating", "ip", "list"),
    ("volume", "type", "list"), ("availability", "zone", "list"),
    ("limits", "show"), ("quota", "show"),
    ("server", "list"), ("keypair", "list"),
    ("endpoint", "list"), ("catalog", "list"), ("region", "list"),
]

SECTIONS = {
    "flavors": ["flavor", "list", "--long"],
    "images": ["image", "list", "--long"],
    "volume_types": ["volume", "type", "list"],
    "availability_zones": ["availability", "zone", "list", "--compute"],
    "networks": ["network", "list", "--long"],
    "limits": ["limits", "show", "--absolute"],
    "quota": ["quota", "show"],
    "servers_existing": ["server", "list"],
}

SECRET_KEY = re.compile(r"token|secret|password|credential", re.I)
ID_KEY = re.compile(r"^(project_id|account_id|user_id|tenant_id)$", re.I)


def redact(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if SECRET_KEY.search(k):
                continue
            out[k] = "REDACTED" if ID_KEY.match(k) else redact(v)
        return out
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    return obj


def check_allowed(argv):
    """Refuse any openstack argv outside the read-only allowlist."""
    for prefix in ALLOWED:
        if tuple(argv[: len(prefix)]) == prefix:
            return True
    raise SystemExit(f"GEWEIGERD (niet in read-only allowlist): openstack {' '.join(argv)}")


def run_live_section(argv):
    check_allowed(argv)
    proc = subprocess.run(
        ["openstack", *argv, "-f", "json"],
        capture_output=True, text=True, timeout=120, check=False,
    )
    if proc.returncode != 0:
        raise SystemExit(f"openstack {' '.join(argv)} faalde rc={proc.returncode}: {proc.stderr[:300]}")
    return json.loads(proc.stdout)


def load_fixture(fixture_dir, section):
    path = os.path.join(fixture_dir, f"{section}.json")
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    if doc.get("_fixture") is not True:
        raise SystemExit(f"{path}: ontbrekende \"_fixture\": true markering; weiger ongemarkeerde mock-data")
    return doc["data"]


def _get(row, *names, default=None):
    for n in names:
        if isinstance(row, dict) and row.get(n) is not None:
            return row[n]
    return default


def analyse(data):
    """Derive tfvars + decision rows from (fixture or live) sections."""
    flavors = data.get("flavors") or []
    perm = [f for f in flavors if (_get(f, "RAM", "ram") or 0) <= 8192]
    runner = [f for f in flavors
              if (_get(f, "VCPUs", "vcpus") or 0) >= 8 and (_get(f, "RAM", "ram") or 0) >= 32768]
    images = data.get("images") or []
    uefi = [i for i in images
            if str(_get(i, "hw_firmware_type", default="")).lower() == "uefi"
            or "uefi" in json.dumps(i).lower()]
    quota = data.get("quota") or {}
    if isinstance(quota, list):
        quota = {str(_get(q, "Resource", "resource")): _get(q, "Limit", "limit") for q in quota}
    limits = data.get("limits") or {}
    if isinstance(limits, list):
        limits = {str(_get(q, "Name", "name")): _get(q, "Value", "value") for q in limits}
    azs = data.get("availability_zones") or []
    nets = data.get("networks") or []
    ext = [n for n in nets if _get(n, "router:external", "External", "external") in (True, "true", "True")]

    tfvars = {
        "_comment": "Generated by infra/golf7/dc4/discovery.py. Human review "
                    "required; never auto-apply. GAPs stay variables, not guesses.",
        "dc4_permanent_flavors_le_8gb": sorted(str(_get(f, "Name", "name")) for f in perm),
        "dc4_tamarin104_runner_flavors": sorted(str(_get(f, "Name", "name")) for f in runner),
        "dc4_uefi_images": sorted(str(_get(i, "Name", "name")) for i in uefi),
        "dc4_availability_zones": sorted(str(_get(a, "Zone Name", "zoneName", "name")) for a in azs),
        "dc4_external_networks": sorted(str(_get(n, "Name", "name")) for n in ext),
        "dc4_volume_types": sorted(str(_get(v, "Name", "name")) for v in (data.get("volume_types") or [])),
        # Ticket-only answers: explicit null = GAP, parametrised, never guessed.
        "dc4_vrrp_allowed_address_pairs": None,
        "dc4_private_mtu": None,
        "dc4_virtio_xdp_native": None,
        "dc4_fip_antiddos_udp443": None,
        "dc4_vtpm_sev_snp": None,
        "dc4_object_storage_cidrs": None,
        "dc4_outbound_tcp25_ptr": None,
    }

    def yn(cond):
        return "API-bewijs aanwezig" if cond else "GAP (API toont niets)"

    rows = [
        ("Permanente flavors <=8 GB RAM (2027-prijsguard)", yn(perm),
         ", ".join(tfvars["dc4_permanent_flavors_le_8gb"]) or "-"),
        ("#104 runner-flavor >=8 vCPU/32 GB", yn(runner),
         ", ".join(tfvars["dc4_tamarin104_runner_flavors"]) or "-"),
        ("UEFI/Secure-Boot images", yn(uefi),
         ", ".join(tfvars["dc4_uefi_images"]) or "custom Glance-image = ticket"),
        ("Availability zones / anti-affinity basis", yn(azs),
         ", ".join(tfvars["dc4_availability_zones"]) or "-"),
        ("Externe netwerken / FIP-pool", yn(ext),
         ", ".join(tfvars["dc4_external_networks"]) or "-"),
        ("Volume types (WAL-keuze)", yn(tfvars["dc4_volume_types"]),
         ", ".join(tfvars["dc4_volume_types"]) or "-"),
        ("Quota/limits (Level 2 zichtbaar?)", yn(quota or limits),
         f"quota-keys={sorted(quota)[:8]} limits-keys={sorted(limits)[:8]}"),
        ("VRRP + allowed-address-pairs vs FIP-API failover", "GAP",
         "ticket INK-WZY-83648-794 / staging-test; API-list bewijst dit niet"),
        ("Private MTU", "GAP", "ticket/staging; subnet-list toont geen MTU-garantie"),
        ("virtio-net multi-queue / native XDP", "GAP", "ticket/staging op echte node"),
        ("Anti-DDoS op FIP incl. UDP/443", "GAP", "ticket; geen API-veld"),
        ("vTPM 2.0 / AMD SEV-SNP", "GAP", "ticket; image-properties alleen deels"),
        ("Object Storage CIDRs + interne routing (alleen dc4-a publiek)", "GAP",
         "ticket; stabiele CIDRs nodig voor diode-pinning"),
        ("Outbound TCP/25 + custom PTR", "GAP", "ticket; cutover-gate voor Stalwart"),
        ("Direct IPv6/dual-stack op FIP", "GAP",
         "deels API (subnet ip_version) + ticket voor FIP-gedrag"),
    ]
    return tfvars, rows


def render_matrix(source, rows):
    lines = [
        "# dc4-a decision matrix (gegenereerd, niet handmatig bewerken)",
        "",
        f"Bron: **{source}**" + (" — FIXTURE/MOCK, geen live waarheid."
                                 if source == "fixture" else " — live read-only API."),
        "Regel: wat de API niet toont blijft GAP-variabele (null in tfvars),",
        "nooit een geraden waarde. Ticket: INK-WZY-83648-794.",
        "",
        "| Vraag | Status | Bewijs / volgende stap |",
        "|---|---|---|",
    ]
    lines += [f"| {q} | {s} | {e} |" for q, s, e in rows]
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fixture-dir")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args(argv)
    if bool(args.fixture_dir) == bool(args.live):
        ap.error("kies exact een van --fixture-dir / --live")
    source = "fixture" if args.fixture_dir else "live"
    data = {}
    for section, cmd in SECTIONS.items():
        raw = load_fixture(args.fixture_dir, section) if args.fixture_dir else run_live_section(cmd)
        data[section] = redact(raw)
    tfvars, rows = analyse(data)
    os.makedirs(args.out_dir, exist_ok=True)
    with open(os.path.join(args.out_dir, "dc4-discovery.json"), "w", encoding="utf-8") as fh:
        json.dump({"source": source, "sections": data}, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with open(os.path.join(args.out_dir, "dc4.auto.tfvars.json"), "w", encoding="utf-8") as fh:
        json.dump(tfvars, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with open(os.path.join(args.out_dir, "DECISION-MATRIX.md"), "w", encoding="utf-8") as fh:
        fh.write(render_matrix(source, rows))
    print(f"OK source={source} sections={len(data)} out={args.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
