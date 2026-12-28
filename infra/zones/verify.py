#!/usr/bin/env python3
"""Deterministic 3-zone / immutable-node policy verifier.

Zones (ADR-000): Edge, Connector-Broker, Core. Each zone directory
holds zone.json (the allowlist contract), node.nft (nftables
artifact), rout-zone.service (systemd unit) and the dm-verity
policy inside zone.json. This verifier cross-checks the artifacts
against the contract and against fixed zone invariants that no
zone.json edit can widen:

- Edge is the only zone with public inbound (80/443); Core has
  zero egress; no zone accepts inbound 22 (no SSH, ever) or any
  port outside its allowlist; nftables default policy is drop on
  input/output/forward and the accept rules encode exactly the
  allowlist (no extra, no missing, no wildcard accepts).
- systemd hardening directives are present with exact values;
  capabilities are a subset of the zone allowlist and never
  include dangerous caps; NoNewPrivileges/ProtectSystem=strict/
  MemoryDenyWriteExecute cannot be weakened or dropped.
- dm-verity: required, read-only root, mode restart|panic (never
  ignore), no writable overlay, root hash is a real sha256 hex
  pin or the explicit PINNED_AT_BUILD template token (template
  mode only, reported as TEMPLATE, never as a pinned PASS).

Stdlib only, no network, deterministic output. Exit 1 with one
FAIL line per violation; exit 0 prints per-zone PASS/TEMPLATE.
"""
import json
import re
import sys
from pathlib import Path

ZONES = ("edge", "connector-broker", "core")
# Fixed invariants: zone.json may narrow, never widen past these.
MAX_INBOUND = {"edge": {80, 443}, "connector-broker": {8443}, "core": {8443}}
MAX_EGRESS = {"edge": {8443}, "connector-broker": {443, 8443}, "core": set()}
MAX_CAPS = {"edge": {"CAP_NET_BIND_SERVICE"}, "connector-broker": set(), "core": set()}
DANGEROUS_CAPS = {
    "CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_MODULE", "CAP_SYS_RAWIO",
    "CAP_SYS_PTRACE", "CAP_DAC_OVERRIDE", "CAP_SETUID", "CAP_SETGID",
    "CAP_SYS_TIME", "CAP_SYSLOG", "CAP_AUDIT_CONTROL", "CAP_MAC_ADMIN",
}
REQUIRED_SYSTEMD = {
    "NoNewPrivileges": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "PrivateTmp": "yes",
    "PrivateDevices": "yes",
    "PrivateUsers": "yes",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectKernelLogs": "yes",
    "ProtectControlGroups": "yes",
    "ProtectHostname": "yes",
    "ProtectClock": "yes",
    "LockPersonality": "yes",
    "MemoryDenyWriteExecute": "yes",
    "RemoveIPC": "yes",
    "RestrictSUIDSGID": "yes",
    "RestrictRealtime": "yes",
    "RestrictNamespaces": "yes",
    "SystemCallFilter": "@system-service",
    "SystemCallErrorNumber": "EPERM",
    "UMask": "0077",
}


def parse_systemd(text):
    directives = {}
    section = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            directives.setdefault(section, {})[key.strip()] = value.strip()
    return directives


def parse_nft(text):
    """Return (policies, inbound_ports, egress_ports, wildcards)."""
    policies = {}
    ports = {"input": set(), "output": set()}
    wildcards = []
    chain = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("#"):
            continue
        m = re.match(r"chain (\w+) \{", line)
        if m:
            chain = m.group(1)
            continue
        m = re.search(r"policy (\w+);", line)
        if m and chain:
            policies[chain] = m.group(1)
        if "accept" in line:
            m = re.search(r"tcp dport (\d+) accept", line)
            if m and chain in ports:
                ports[chain].add(int(m.group(1)))
            elif "ct state" in line or 'iifname "lo"' in line or 'oifname "lo"' in line:
                pass
            else:
                wildcards.append(line)
    return policies, ports["input"], ports["output"], wildcards


def check_zone(root: Path, zone: str) -> tuple[list[str], bool]:
    """Return (failures, is_template)."""
    failures = []
    zdir = root / zone
    try:
        contract = json.loads((zdir / "zone.json").read_text())
    except Exception as exc:  # noqa: BLE001 - report, never crash-pass
        return [f"{zone}: zone.json unreadable: {exc}"], False
    if contract.get("zone") != zone:
        failures.append(f"{zone}: zone.json zone field mismatch")
    inbound = set(contract.get("allowed_inbound_tcp", []))
    egress = set(contract.get("allowed_egress_tcp", []))
    caps = set(contract.get("allowed_capabilities", []))
    if not inbound <= MAX_INBOUND[zone]:
        failures.append(f"{zone}: inbound {sorted(inbound - MAX_INBOUND[zone])} exceeds zone ceiling")
    if not egress <= MAX_EGRESS[zone]:
        failures.append(f"{zone}: egress {sorted(egress - MAX_EGRESS[zone])} exceeds zone ceiling")
    if 22 in inbound or 22 in egress:
        failures.append(f"{zone}: SSH port 22 must never be allowed")
    if not caps <= MAX_CAPS[zone] or caps & DANGEROUS_CAPS:
        failures.append(f"{zone}: capabilities {sorted(caps)} exceed zone ceiling")

    # nftables artifact must encode exactly the contract.
    nft_path = zdir / "node.nft"
    if not nft_path.is_file():
        failures.append(f"{zone}: node.nft missing")
    else:
        policies, nft_in, nft_out, wildcards = parse_nft(nft_path.read_text())
        for chain in ("input", "output", "forward"):
            if policies.get(chain) != "drop":
                failures.append(f"{zone}: nft {chain} policy is {policies.get(chain)!r}, must be drop")
        if nft_in != inbound:
            failures.append(f"{zone}: nft inbound {sorted(nft_in)} != contract {sorted(inbound)}")
        if nft_out != egress:
            failures.append(f"{zone}: nft egress {sorted(nft_out)} != contract {sorted(egress)}")
        if wildcards:
            failures.append(f"{zone}: nft wildcard accept rules: {wildcards}")

    # systemd unit hardening, exact values.
    unit_path = zdir / "rout-zone.service"
    if not unit_path.is_file():
        failures.append(f"{zone}: rout-zone.service missing")
    else:
        service = parse_systemd(unit_path.read_text()).get("Service", {})
        for key, expected in REQUIRED_SYSTEMD.items():
            if service.get(key) != expected:
                failures.append(
                    f"{zone}: systemd {key}={service.get(key)!r}, must be {expected!r}")
        for key in ("CapabilityBoundingSet", "AmbientCapabilities"):
            unit_caps = set(service.get(key, "").split())
            if unit_caps != caps:
                failures.append(
                    f"{zone}: systemd {key} {sorted(unit_caps)} != contract {sorted(caps)}")
            if unit_caps & DANGEROUS_CAPS:
                failures.append(f"{zone}: systemd {key} holds dangerous caps")
        if not service.get("User") or service.get("User") == "root":
            failures.append(f"{zone}: systemd User must be a non-root zone user")
        families = set(service.get("RestrictAddressFamilies", "").split())
        if not families or not families <= {"AF_INET", "AF_INET6", "AF_UNIX"}:
            failures.append(f"{zone}: RestrictAddressFamilies {sorted(families)} not minimal")

    # dm-verity immutable-root policy.
    verity = contract.get("verity", {})
    is_template = False
    if verity.get("required") is not True:
        failures.append(f"{zone}: dm-verity must be required")
    if verity.get("root_readonly") is not True:
        failures.append(f"{zone}: verity root must be read-only")
    if verity.get("mode") not in ("restart", "panic"):
        failures.append(f"{zone}: verity mode {verity.get('mode')!r} must be restart|panic")
    if verity.get("overlay_writable") is not False:
        failures.append(f"{zone}: writable overlay on verity root is forbidden")
    if verity.get("hash_algorithm") != "sha256":
        failures.append(f"{zone}: verity hash_algorithm must be sha256")
    root_hash = verity.get("root_hash", "")
    if root_hash == "PINNED_AT_BUILD":
        if verity.get("template") is not True:
            failures.append(f"{zone}: PINNED_AT_BUILD token outside template mode")
        is_template = True
    elif not re.fullmatch(r"[0-9a-f]{64}", root_hash or "") or set(root_hash) == {"0"}:
        failures.append(f"{zone}: verity root_hash is not a real sha256 pin")
    return failures, is_template


def check(root: Path) -> tuple[list[str], dict[str, bool]]:
    failures, templates = [], {}
    for zone in ZONES:
        zone_failures, is_template = check_zone(root, zone)
        failures.extend(zone_failures)
        templates[zone] = is_template
    return failures, templates


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).parent
    failures, templates = check(root)
    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    for zone in ZONES:
        label = "TEMPLATE (root hash pinned at image build)" if templates[zone] else "PASS"
        print(f"{label} {zone}: nft default-drop + exact allowlist, "
              f"systemd hardening {len(REQUIRED_SYSTEMD)} directives, dm-verity policy")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
