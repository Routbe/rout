"""Host simulator of the tkey-rout-signer device app (SPEC.md).

Implements the exact command/state-machine semantics of the spec so
host client code and verifier logic can be tested without hardware.
The CDI here is a fixed public test value: every key derived in
simulation is worthless by construction.
"""
import hashlib
import struct
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ed25519_ref as ed

DOMAINS = {0x01: b"ROUTMF03", 0x02: b"ROUT-TUF-ROOT-V1", 0x03: b"ROUT-POLICY-V2"}
MAX_PAYLOAD = 1_048_576
TEST_CDI = hashlib.sha256(b"ROUT-TKEY-SIMULATOR-TEST-CDI-NOT-A-SECRET").digest()

CMD_GET_INFO, CMD_GET_PUBKEY, CMD_BEGIN_SIGN = 0x01, 0x03, 0x05
CMD_LOAD_DATA, CMD_GET_SIG, CMD_ABORT, CMD_GET_FINGERPRINT = 0x07, 0x09, 0x0B, 0x0D
RSP_ERROR = 0xFF
ERR_UNKNOWN_CMD, ERR_BAD_DOMAIN, ERR_BAD_LENGTH = 1, 2, 3
ERR_BAD_STATE, ERR_NO_TOUCH, ERR_OVERSIZE = 4, 5, 6


def derive_seed(cdi: bytes, domain_id: int) -> bytes:
    tag = DOMAINS[domain_id]
    return hashlib.blake2s(b"ROUT-TKEY-DERIVE-V1\x00" + tag, key=cdi, digest_size=32).digest()


def transcript(domain_id: int, payload: bytes) -> bytes:
    return (
        b"ROUT-TKEY-SIGN-V1\x00" + DOMAINS[domain_id] + b"\x00"
        + struct.pack(">Q", len(payload)) + hashlib.sha256(payload).digest()
    )


def verify_signature(domain_id: int, pubkey: bytes, payload: bytes, sig: bytes) -> bool:
    """Verifier-side helper: what ROUTMF03/TUF/POLICY verifiers must do."""
    if domain_id not in DOMAINS:
        return False
    return ed.verify(pubkey, transcript(domain_id, payload), sig)


class Simulator:
    """One simulated device. `touch` is set by the test harness to
    model the physical touch sensor; the host protocol itself has no
    way to set it (that separation is the point)."""

    def __init__(self, cdi: bytes = TEST_CDI):
        self._cdi = cdi
        self.touch = False
        self._reset_session()

    def _reset_session(self):
        self._state = "IDLE"
        self._domain = None
        self._total = 0
        self._received = 0
        self._hash = None

    def _error(self, reason):
        self._reset_session()
        return (RSP_ERROR, bytes([reason]))

    def handle(self, code: int, payload: bytes = b""):
        if code == CMD_GET_INFO:
            return (code + 1, b"rout" + struct.pack("<I", 0) + bytes([0b111]))
        if code in (CMD_GET_PUBKEY, CMD_GET_FINGERPRINT):
            if len(payload) != 1 or payload[0] not in DOMAINS:
                return (RSP_ERROR, bytes([ERR_BAD_DOMAIN]))  # read-only: session untouched
            pub = ed.public_key(derive_seed(self._cdi, payload[0]))
            if code == CMD_GET_PUBKEY:
                return (code + 1, pub)
            return (code + 1, hashlib.sha256(pub).digest()[:8])
        if code == CMD_ABORT:
            self._reset_session()
            return (code + 1, b"\x00")
        if code == CMD_BEGIN_SIGN:
            if self._state != "IDLE":
                return self._error(ERR_BAD_STATE)
            if len(payload) != 5 or payload[0] not in DOMAINS:
                return self._error(ERR_BAD_DOMAIN)
            total = struct.unpack("<I", payload[1:])[0]
            if total == 0 or total > MAX_PAYLOAD:
                return self._error(ERR_BAD_LENGTH)
            self._state, self._domain, self._total = "RECEIVING", payload[0], total
            self._received, self._hash = 0, hashlib.sha256()
            return (code + 1, b"\x00")
        if code == CMD_LOAD_DATA:
            if self._state != "RECEIVING":
                return self._error(ERR_BAD_STATE)
            if len(payload) == 0 or len(payload) > 127:
                return self._error(ERR_BAD_LENGTH)
            if self._received + len(payload) > self._total:
                return self._error(ERR_OVERSIZE)
            self._hash.update(payload)
            self._received += len(payload)
            if self._received == self._total:
                self._state = "READY"
            return (code + 1, b"\x00" + struct.pack("<I", self._received))
        if code == CMD_GET_SIG:
            if self._state != "READY":
                return self._error(ERR_BAD_STATE)
            if not self.touch:
                return self._error(ERR_NO_TOUCH)
            self.touch = False  # one touch, one signature
            msg = (
                b"ROUT-TKEY-SIGN-V1\x00" + DOMAINS[self._domain] + b"\x00"
                + struct.pack(">Q", self._total) + self._hash.digest()
            )
            sig = ed.sign(derive_seed(self._cdi, self._domain), msg)
            self._reset_session()
            return (code + 1, sig)
        return self._error(ERR_UNKNOWN_CMD)


def sign_payload(sim: Simulator, domain_id: int, payload: bytes) -> bytes:
    """Host-side convenience: full BEGIN/LOAD/GET_SIG round trip.
    Caller must set sim.touch = True to model physical presence."""
    code, _ = sim.handle(CMD_BEGIN_SIGN, bytes([domain_id]) + struct.pack("<I", len(payload)))
    assert code != RSP_ERROR, "BEGIN_SIGN rejected"
    for i in range(0, len(payload), 127):
        code, _ = sim.handle(CMD_LOAD_DATA, payload[i:i + 127])
        assert code != RSP_ERROR, "LOAD_DATA rejected"
    code, sig = sim.handle(CMD_GET_SIG)
    assert code != RSP_ERROR, "GET_SIG rejected"
    return sig
