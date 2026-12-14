#!/usr/bin/env python3
"""Chaos: DNSSEC fault injection — bogus data must never validate.

A self-contained RFC 4034/6605 validation model (algorithm 13,
ECDSA P-256/SHA-256) over a synthetic zone, signed with openssl.
It proves the fail-closed contract the cutover gate relies on
(infra/scripts/verify-dns-cutover.py --require-dnssec): a DS digest
that does not match the DNSKEY, a tampered RRset, an expired or
not-yet-valid RRSIG, and an attacker keypair that re-signs the zone
all validate as BOGUS, while the intact chain validates.

Honest scope: this is the validation logic, not a resolver. A real
validating resolver (Unbound) against the staging authoritative
servers, multi-signer DS sets (Infomaniak + deSEC) and DANE/TLSA
under fault remain staging acceptance gates; see README.md here.
No live DNS is touched.
"""

import hashlib
import struct
import subprocess
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path

ALG_ECDSAP256SHA256 = 13
TYPE_A = 1
TYPE_DNSKEY = 48
CLASS_IN = 1


def wire_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("ascii").lower()
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def key_tag(dnskey_rdata: bytes) -> int:
    """RFC 4034 Appendix B key tag."""
    acc = 0
    for i, byte in enumerate(dnskey_rdata):
        acc += byte << 8 if i % 2 == 0 else byte
    acc += (acc >> 16) & 0xFFFF
    return acc & 0xFFFF


@dataclass(frozen=True)
class Zone:
    owner: str
    ttl: int
    a_rdata: bytes  # 4-byte IPv4 address
    dnskey_rdata: bytes
    ds_digest: bytes  # SHA-256(owner wire | DNSKEY rdata), DS digest type 2
    rrsig_header: bytes  # RRSIG rdata without the signature
    signature: bytes  # raw r||s, 64 bytes
    inception: int
    expiration: int


def _openssl(args: list[str], data: bytes = b"") -> bytes:
    result = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(f"openssl {args[0]} failed: {result.stderr.decode(errors='replace')}")
    return result.stdout


def _der_to_raw(der: bytes) -> bytes:
    # ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
    assert der[0] == 0x30
    pos = 2
    if der[1] & 0x80:
        pos += der[1] & 0x7F
    values = []
    for _ in range(2):
        assert der[pos] == 0x02
        length = der[pos + 1]
        values.append(int.from_bytes(der[pos + 2 : pos + 2 + length], "big"))
        pos += 2 + length
    return values[0].to_bytes(32, "big") + values[1].to_bytes(32, "big")


def _raw_to_der(raw: bytes) -> bytes:
    def integer(value: bytes) -> bytes:
        trimmed = value.lstrip(b"\x00") or b"\x00"
        if trimmed[0] & 0x80:
            trimmed = b"\x00" + trimmed
        return b"\x02" + bytes([len(trimmed)]) + trimmed

    body = integer(raw[:32]) + integer(raw[32:])
    return b"\x30" + bytes([len(body)]) + body


class Signer:
    """One ECDSA P-256 zone-signing key, generated in a temp dir."""

    def __init__(self, work: Path, label: str):
        self.key_path = work / f"{label}.key"
        self.pub_path = work / f"{label}.pub"
        _openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.key_path)])
        _openssl(["ec", "-in", str(self.key_path), "-pubout", "-out", str(self.pub_path)])
        der = _openssl(["ec", "-in", str(self.key_path), "-pubout", "-outform", "DER"])
        point = der[-65:]
        assert point[0] == 0x04, "expected uncompressed EC point"
        # DNSKEY rdata: flags=256 (ZSK), protocol=3, algorithm=13, x||y.
        self.dnskey_rdata = struct.pack("!HBB", 256, 3, ALG_ECDSAP256SHA256) + point[1:]

    def sign(self, data: bytes) -> bytes:
        der = _openssl(["dgst", "-sha256", "-sign", str(self.key_path)], data)
        return _der_to_raw(der)

    def verify(self, data: bytes, signature: bytes) -> bool:
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(_raw_to_der(signature))
            sig_path = handle.name
        try:
            result = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", str(self.pub_path), "-signature", sig_path],
                input=data,
                capture_output=True,
            )
            return result.returncode == 0
        finally:
            Path(sig_path).unlink(missing_ok=True)


def _rrsig_header(owner: str, ttl: int, inception: int, expiration: int, tag: int) -> bytes:
    labels = len(owner.rstrip(".").split("."))
    return (
        struct.pack("!HBBIIIH", TYPE_A, ALG_ECDSAP256SHA256, labels, ttl, expiration, inception, tag)
        + wire_name(owner)
    )


def _signed_data(zone: Zone) -> bytes:
    rrset = (
        wire_name(zone.owner)
        + struct.pack("!HHIH", TYPE_A, CLASS_IN, zone.ttl, len(zone.a_rdata))
        + zone.a_rdata
    )
    return zone.rrsig_header + rrset


def make_zone(signer: Signer, owner: str = "rout.be", now: int | None = None) -> Zone:
    now = int(time.time()) if now is None else now
    inception, expiration = now - 3600, now + 14 * 86_400
    zone = Zone(
        owner=owner,
        ttl=3600,
        a_rdata=bytes([192, 0, 2, 10]),  # TEST-NET-1, synthetic
        dnskey_rdata=signer.dnskey_rdata,
        ds_digest=hashlib.sha256(wire_name(owner) + signer.dnskey_rdata).digest(),
        rrsig_header=_rrsig_header(owner, 3600, inception, expiration, key_tag(signer.dnskey_rdata)),
        signature=b"",
        inception=inception,
        expiration=expiration,
    )
    return replace(zone, signature=signer.sign(_signed_data(zone)))


def validate(zone: Zone, signer: Signer, now: int | None = None) -> tuple[bool, str]:
    """Fail-closed validation: any mismatch is BOGUS with a reason."""
    now = int(time.time()) if now is None else now
    expected_ds = hashlib.sha256(wire_name(zone.owner) + zone.dnskey_rdata).digest()
    if expected_ds != zone.ds_digest:
        return False, "ds_digest_mismatch"
    if zone.dnskey_rdata != signer.dnskey_rdata:
        return False, "dnskey_not_the_ds_key"
    if not (zone.inception <= now <= zone.expiration):
        return False, "rrsig_outside_validity_window"
    header = _rrsig_header(
        zone.owner, zone.ttl, zone.inception, zone.expiration, key_tag(zone.dnskey_rdata)
    )
    if header != zone.rrsig_header:
        return False, "rrsig_header_mismatch"
    if not signer.verify(_signed_data(zone), zone.signature):
        return False, "rrsig_signature_invalid"
    return True, "secure"


def run_chaos() -> list[str]:
    """Returns one line per scenario; raises on any wrong verdict."""
    lines: list[str] = []
    now = int(time.time())
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        signer = Signer(work, "zsk")
        attacker = Signer(work, "attacker")
        zone = make_zone(signer, now=now)

        def expect(label: str, candidate: Zone, who: Signer, want_ok: bool, at: int = now) -> None:
            ok, reason = validate(candidate, who, now=at)
            if ok != want_ok:
                raise AssertionError(f"{label}: want ok={want_ok}, got ok={ok} ({reason})")
            lines.append(f"ok {label} verdict={'secure' if ok else 'bogus'} reason={reason}")

        expect("intact_chain", zone, signer, True)
        # Fault 1: tampered A record under the original signature.
        expect("tampered_a_record", replace(zone, a_rdata=bytes([192, 0, 2, 99])), signer, False)
        # Fault 2: DS in the parent points at a different key.
        expect("ds_digest_mismatch", replace(zone, ds_digest=b"\x00" * 32), signer, False)
        # Fault 3: attacker re-signs the whole zone with their own key;
        # the parent DS still names the real key, so this is bogus even
        # though the attacker's signature is internally consistent.
        forged = make_zone(attacker, now=now)
        forged = replace(forged, ds_digest=zone.ds_digest)
        expect("attacker_resigned_zone", forged, attacker, False)
        # Fault 4: expired RRSIG (signer stopped refreshing).
        expect("expired_rrsig", zone, signer, False, at=zone.expiration + 1)
        # Fault 5: RRSIG from the future (clock skew / replay).
        expect("future_rrsig", zone, signer, False, at=zone.inception - 1)
        # Fault 6: single-bit signature corruption.
        flipped = bytes([zone.signature[0] ^ 1]) + zone.signature[1:]
        expect("corrupted_signature", replace(zone, signature=flipped), signer, False)
    return lines


if __name__ == "__main__":
    for line in run_chaos():
        print(line)
    print("CHAOS_DNSSEC_PASS faults=6 bogus=6 intact=secure")
