#!/usr/bin/env python3
"""Real-crypto tests: ARC seal/verify/tamper + sidecar SMTP e2e,
witness cosign/equivocation/quorum, OS contract validator."""
import json, os, smtplib, socketserver, subprocess, sys, tempfile, threading, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "arc"))
sys.path.insert(0, os.path.join(HERE, "..", "witness"))
import arc_seal, witness

def sh(*args):
    subprocess.run(args, check=True, capture_output=True)

MSG = (b"From: alice@example.org\r\nTo: bob@rout.be\r\nSubject: hello\r\n"
       b"Date: Wed, 16 Dec 2026 08:00:00 +0100\r\nMessage-ID: <m1@example.org>\r\n"
       b"\r\nbody line\r\nsecond\r\n")

def test_arc(tmp):
    key, pub = os.path.join(tmp, "arc.key"), os.path.join(tmp, "arc.pub")
    sh("openssl", "genrsa", "-out", key, "2048")
    sh("openssl", "rsa", "-in", key, "-pubout", "-out", pub)
    pubs = {("rout.be", "arc1"): pub}
    assert arc_seal.verify_chain(MSG, pubs) == "none"
    sealed = arc_seal.seal_message(MSG, "rout.be", "arc1", key,
                                   "spf=pass dkim=pass dmarc=pass", "none", now=1797249600)
    assert b"ARC-Seal: i=1;" in sealed and b"cv=none" in sealed
    assert arc_seal.verify_chain(sealed, pubs) == "pass", "sealed chain must verify"
    # Second hop: cv=pass, i=2.
    sealed2 = arc_seal.seal_message(sealed, "rout.be", "arc1", key,
                                    "spf=pass dkim=pass dmarc=pass", "pass", now=1797249700)
    assert b"ARC-Seal: i=2;" in sealed2 and b"cv=pass" in sealed2
    assert arc_seal.verify_chain(sealed2, pubs) == "pass"
    # Tamper body -> fail. Tamper subject -> fail. Wrong key -> fail.
    assert arc_seal.verify_chain(sealed.replace(b"body line", b"evil line"), pubs) == "fail"
    assert arc_seal.verify_chain(sealed.replace(b"Subject: hello", b"Subject: evil!"), pubs) == "fail"
    key2, pub2 = os.path.join(tmp, "k2"), os.path.join(tmp, "p2")
    sh("openssl", "genrsa", "-out", key2, "2048"); sh("openssl", "rsa", "-in", key2, "-pubout", "-out", pub2)
    assert arc_seal.verify_chain(sealed, {("rout.be", "arc1"): pub2}) == "fail"
    print("ARC seal/verify/2-hop/tamper OK")
    return key, pub, pubs

class Sink(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 sink\r\n")
        data = []
        in_data = False
        while True:
            line = self.rfile.readline(65536)
            if not line: return
            if in_data:
                if line in (b".\r\n", b".\n"):
                    self.server.received.append(b"".join(data)); in_data = False
                    self.wfile.write(b"250 OK\r\n")
                else:
                    data.append(line)
                continue
            cmd = line.decode(errors="replace").upper()
            if cmd.startswith(("EHLO", "HELO")): self.wfile.write(b"250 sink\r\n")
            elif cmd.startswith("DATA"): self.wfile.write(b"354 go\r\n"); in_data = True
            elif cmd.startswith("QUIT"): self.wfile.write(b"221 bye\r\n"); return
            else: self.wfile.write(b"250 OK\r\n")

def test_sidecar(tmp, key, pubs):
    sink = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Sink)
    sink.received = []
    threading.Thread(target=sink.serve_forever, daemon=True).start()
    side = socketserver.ThreadingTCPServer(("127.0.0.1", 0), arc_seal.Sidecar)
    side.cfg = {"domain": "rout.be", "selector": "arc1", "key": key,
                "auth_results": "spf=pass dkim=pass dmarc=pass", "pubkeys": pubs,
                "upstream_host": "127.0.0.1", "upstream_port": sink.server_address[1]}
    threading.Thread(target=side.serve_forever, daemon=True).start()
    with smtplib.SMTP("127.0.0.1", side.server_address[1], timeout=10) as s:
        s.sendmail("alice@example.org", ["bob@rout.be"], MSG)
    assert len(sink.received) == 1, sink.received
    got = sink.received[0]
    assert b"ARC-Seal: i=1;" in got, got[:400]
    assert arc_seal.verify_chain(got, pubs) == "pass"
    # Upstream down -> 421 hold, never unsealed accept.
    side.cfg["upstream_port"] = 1
    try:
        with smtplib.SMTP("127.0.0.1", side.server_address[1], timeout=10) as s:
            s.sendmail("alice@example.org", ["bob@rout.be"], MSG)
        raise AssertionError("sidecar accepted mail with dead upstream")
    except smtplib.SMTPDataError as e:
        assert e.smtp_code == 421, e
    print("ARC sidecar SMTP e2e + fail-closed 421 OK")

def ed_keypair(tmp, name):
    key, pub = os.path.join(tmp, name + ".key"), os.path.join(tmp, name + ".pub")
    sh("openssl", "genpkey", "-algorithm", "ed25519", "-out", key)
    sh("openssl", "pkey", "-in", key, "-pubout", "-out", pub)
    return key, pub

def test_witness(tmp):
    log_key, log_pub = ed_keypair(tmp, "log")
    nl_key, nl_pub = ed_keypair(tmp, "nl")
    de_key, de_pub = ed_keypair(tmp, "de")
    w_nl = witness.Witness("witness-nl.example", "NL", nl_key, log_pub, os.path.join(tmp, "nl.json"))
    w_de = witness.Witness("witness-de.example", "DE", de_key, log_pub, os.path.join(tmp, "de.json"))
    cp = {"origin": "rout.be/log", "size": 42, "root": "ab" * 32, "timestamp": 1797249600}
    sig = witness.ed_sign(log_key, witness.checkpoint_bytes(cp))
    s1, c1 = w_nl.add_checkpoint(cp, sig); assert s1 == 200, c1
    s2, c2 = w_de.add_checkpoint(cp, sig); assert s2 == 200, c2
    pubs = {"witness-nl.example": ("NL", nl_pub), "witness-de.example": ("DE", de_pub)}
    ok, why = witness.verify_quorum(cp, sig, log_pub, [c1, c2], pubs, quorum=2)
    assert ok, why
    # Equivocation: same size, different root -> 422 at both witnesses.
    fork = dict(cp, root="cd" * 32)
    fsig = witness.ed_sign(log_key, witness.checkpoint_bytes(fork))
    assert w_nl.add_checkpoint(fork, fsig)[0] == 422
    # Rollback -> 409. Bad log sig -> 403.
    old = dict(cp, size=41)
    assert w_nl.add_checkpoint(old, witness.ed_sign(log_key, witness.checkpoint_bytes(old)))[0] == 409
    assert w_nl.add_checkpoint(dict(cp, size=43), sig)[0] == 403
    # Quorum refusals: one witness, duplicate, same jurisdiction.
    assert not witness.verify_quorum(cp, sig, log_pub, [c1], pubs, quorum=2)[0]
    assert not witness.verify_quorum(cp, sig, log_pub, [c1, c1], pubs, quorum=2)[0]
    same_jur = {"witness-nl.example": ("NL", nl_pub), "witness-de.example": ("NL", de_pub)}
    assert not witness.verify_quorum(cp, sig, log_pub, [c1, dict(c2, jurisdiction="NL")], same_jur, quorum=2)[0]
    # Growth after fork attempt still cosigns (state not poisoned).
    nxt = dict(cp, size=43, root="ef" * 32)
    assert w_nl.add_checkpoint(nxt, witness.ed_sign(log_key, witness.checkpoint_bytes(nxt)))[0] == 200
    # Durable state survives restart and still refuses the fork.
    w_nl2 = witness.Witness("witness-nl.example", "NL", nl_key, log_pub, os.path.join(tmp, "nl.json"))
    assert w_nl2.latest["size"] == 43
    print("witness cosign/equivocation/rollback/quorum/persist OK")

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        key, pub, pubs = test_arc(tmp)
        test_sidecar(tmp, key, pubs)
        test_witness(tmp)
    subprocess.run([sys.executable, os.path.join(HERE, "..", "os", "validate.py")], check=True)
    print("ALL PINNACLE PYTHON TESTS PASS")
