import hashlib
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "host"))
import simulator as sim_mod
from simulator import Simulator, sign_payload, verify_signature, DOMAINS


def pubkey(sim, domain):
    code, pub = sim.handle(sim_mod.CMD_GET_PUBKEY, bytes([domain]))
    assert code != sim_mod.RSP_ERROR
    return pub


class TestDomainSeparation(unittest.TestCase):
    def test_three_domains_three_unrelated_keys(self):
        sim = Simulator()
        pubs = {d: pubkey(sim, d) for d in DOMAINS}
        self.assertEqual(len(set(pubs.values())), 3)
        for pub in pubs.values():
            self.assertEqual(len(pub), 32)

    def test_sign_and_verify_each_domain(self):
        sim = Simulator()
        for domain in DOMAINS:
            payload = b"root-material-for-domain-%d" % domain
            sim.touch = True
            sig = sign_payload(sim, domain, payload)
            self.assertEqual(len(sig), 64)
            self.assertTrue(verify_signature(domain, pubkey(sim, domain), payload, sig))

    def test_cross_domain_replay_fails(self):
        sim = Simulator()
        payload = b"same payload, wrong domain"
        sim.touch = True
        sig = sign_payload(sim, 0x01, payload)
        for other in (0x02, 0x03):
            self.assertFalse(verify_signature(other, pubkey(sim, other), payload, sig))
            # also fails if attacker presents domain-1 pubkey as domain-2 key
            self.assertFalse(verify_signature(other, pubkey(sim, 0x01), payload, sig))

    def test_tampered_payload_fails(self):
        sim = Simulator()
        sim.touch = True
        sig = sign_payload(sim, 0x02, b"tuf root v1")
        self.assertFalse(verify_signature(0x02, pubkey(sim, 0x02), b"tuf root v2", sig))
        self.assertFalse(verify_signature(0x02, pubkey(sim, 0x02), b"tuf root v1 ", sig))

    def test_different_cdi_different_keys(self):
        other = Simulator(cdi=hashlib.sha256(b"another-device").digest())
        self.assertNotEqual(pubkey(Simulator(), 0x01), pubkey(other, 0x01))

    def test_fingerprint_matches_pubkey(self):
        sim = Simulator()
        code, fp = sim.handle(sim_mod.CMD_GET_FINGERPRINT, b"\x03")
        self.assertEqual(fp, hashlib.sha256(pubkey(sim, 0x03)).digest()[:8])


class TestStateMachine(unittest.TestCase):
    def begin(self, sim, domain=0x01, total=4):
        return sim.handle(sim_mod.CMD_BEGIN_SIGN, bytes([domain]) + struct.pack("<I", total))

    def test_touch_required_and_single_use(self):
        sim = Simulator()
        sim.touch = False
        self.begin(sim)
        sim.handle(sim_mod.CMD_LOAD_DATA, b"data")
        code, err = sim.handle(sim_mod.CMD_GET_SIG)
        self.assertEqual((code, err[0]), (sim_mod.RSP_ERROR, sim_mod.ERR_NO_TOUCH))
        # session was wiped: even with touch now, no signature
        sim.touch = True
        code, _ = sim.handle(sim_mod.CMD_GET_SIG)
        self.assertEqual(code, sim_mod.RSP_ERROR)

    def test_signature_is_single_use(self):
        sim = Simulator()
        sim.touch = True
        sign_payload(sim, 0x01, b"once")
        sim.touch = True
        code, _ = sim.handle(sim_mod.CMD_GET_SIG)
        self.assertEqual(code, sim_mod.RSP_ERROR)

    def test_out_of_order_rejected(self):
        sim = Simulator()
        self.assertEqual(sim.handle(sim_mod.CMD_LOAD_DATA, b"x")[0], sim_mod.RSP_ERROR)
        self.assertEqual(sim.handle(sim_mod.CMD_GET_SIG)[0], sim_mod.RSP_ERROR)
        self.begin(sim)
        code, _ = self.begin(sim)  # interleaving
        self.assertEqual(code, sim_mod.RSP_ERROR)

    def test_zero_and_oversize_rejected_at_begin(self):
        sim = Simulator()
        self.assertEqual(self.begin(sim, total=0)[0], sim_mod.RSP_ERROR)
        self.assertEqual(self.begin(sim, total=sim_mod.MAX_PAYLOAD + 1)[0], sim_mod.RSP_ERROR)

    def test_load_beyond_total_aborts(self):
        sim = Simulator()
        self.begin(sim, total=3)
        code, err = sim.handle(sim_mod.CMD_LOAD_DATA, b"four")
        self.assertEqual((code, err[0]), (sim_mod.RSP_ERROR, sim_mod.ERR_OVERSIZE))
        sim.touch = True
        self.assertEqual(sim.handle(sim_mod.CMD_GET_SIG)[0], sim_mod.RSP_ERROR)

    def test_unknown_domain_and_command(self):
        sim = Simulator()
        self.assertEqual(self.begin(sim, domain=0x7F)[0], sim_mod.RSP_ERROR)
        self.assertEqual(sim.handle(0x55)[0], sim_mod.RSP_ERROR)
        self.assertEqual(sim.handle(sim_mod.CMD_GET_PUBKEY, b"\x7f")[0], sim_mod.RSP_ERROR)

    def test_abort_wipes_session(self):
        sim = Simulator()
        self.begin(sim)
        sim.handle(sim_mod.CMD_LOAD_DATA, b"data")
        sim.handle(sim_mod.CMD_ABORT)
        sim.touch = True
        self.assertEqual(sim.handle(sim_mod.CMD_GET_SIG)[0], sim_mod.RSP_ERROR)

    def test_chunk_boundaries_and_large_payload(self):
        sim = Simulator()
        payload = bytes(range(256)) * 40  # 10240 bytes, many 127-byte chunks
        sim.touch = True
        sig = sign_payload(sim, 0x03, payload)
        self.assertTrue(verify_signature(0x03, pubkey(sim, 0x03), payload, sig))

    def test_readonly_commands_do_not_disturb_session(self):
        sim = Simulator()
        self.begin(sim, total=4)
        pubkey(sim, 0x02)
        sim.handle(sim_mod.CMD_GET_INFO)
        sim.handle(sim_mod.CMD_LOAD_DATA, b"data")
        sim.touch = True
        code, sig = sim.handle(sim_mod.CMD_GET_SIG)
        self.assertNotEqual(code, sim_mod.RSP_ERROR)
        self.assertTrue(verify_signature(0x01, pubkey(sim, 0x01), b"data", sig))


if __name__ == "__main__":
    unittest.main(verbosity=2)
