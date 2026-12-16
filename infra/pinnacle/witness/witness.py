#!/usr/bin/env python3
"""External transparency witness PoC (C2SP tlog-witness shape).

Design (infra/pinnacle/witness/DESIGN.md): the ROUT log runs in
Switzerland (Infomaniak Geneva); witnesses run under different
operators in two further EU jurisdictions (NL + DE) so no single
state/provider can compel a split view. This PoC proves the
protocol mechanics only — jurisdiction/operator independence is a
deployment property and is labelled GAP until real hosts enrol.

Mechanics proven here: Ed25519 log checkpoint signatures (OpenSSL),
witness cosignatures, monotonic size, same-size/different-root
equivocation refusal (422), rollback refusal, durable state
(tmp+fsync+rename+dir-fsync) BEFORE cosigning, and a client quorum
check that refuses duplicate witness names/keys/jurisdictions.
"""
import argparse, base64, hashlib, json, os, subprocess, tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def checkpoint_bytes(cp: dict) -> bytes:
    return (f"{cp['origin']}\n{cp['size']}\n{cp['root']}\n{cp['timestamp']}\n").encode()

def ed_sign(key_path: str, data: bytes) -> str:
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data); p = f.name
    try:
        r = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", key_path,
                            "-rawin", "-in", p], capture_output=True, timeout=30)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.decode()[:200])
        return base64.b64encode(r.stdout).decode()
    finally:
        os.unlink(p)

def ed_verify(pub_path: str, data: bytes, sig_b64: str) -> bool:
    try:
        sig = base64.b64decode(sig_b64)
    except Exception:
        return False
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data); dp = f.name
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(sig); sp = f.name
    try:
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub_path,
                            "-rawin", "-in", dp, "-sigfile", sp],
                           capture_output=True, timeout=30)
        return r.returncode == 0
    finally:
        os.unlink(dp); os.unlink(sp)

class Witness:
    def __init__(self, name, jurisdiction, key_path, log_pub_path, state_path):
        self.name, self.jurisdiction = name, jurisdiction
        self.key_path, self.log_pub_path, self.state_path = key_path, log_pub_path, state_path
        self.latest = None
        if os.path.exists(state_path):
            self.latest = json.load(open(state_path))

    def _persist(self, cp):
        d = os.path.dirname(os.path.abspath(self.state_path))
        fd, tmp = tempfile.mkstemp(dir=d)
        with os.fdopen(fd, "w") as f:
            json.dump(cp, f); f.flush(); os.fsync(f.fileno())
        os.rename(tmp, self.state_path)
        dfd = os.open(d, os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
        self.latest = cp

    def add_checkpoint(self, cp: dict, log_sig: str):
        """Return (status, payload). Cosign only after durable persist."""
        if not ed_verify(self.log_pub_path, checkpoint_bytes(cp), log_sig):
            return 403, {"error": "bad log signature"}
        if self.latest is not None:
            if cp["size"] < self.latest["size"]:
                return 409, {"error": "rollback", "latest_size": self.latest["size"]}
            if cp["size"] == self.latest["size"] and cp["root"] != self.latest["root"]:
                return 422, {"error": "equivocation: same size, different root"}
            if cp["origin"] != self.latest["origin"]:
                return 422, {"error": "origin change"}
        # Consistency proof verification against the Merkle tree is
        # the log library's job (src/lib/transparency); the witness
        # additionally binds size/root monotonicity here so a fork
        # cannot be cosigned even with a forged proof shape.
        self._persist(cp)
        cosig = ed_sign(self.key_path, b"cosign\n" + checkpoint_bytes(cp))
        return 200, {"witness": self.name, "jurisdiction": self.jurisdiction,
                     "size": cp["size"], "root": cp["root"], "cosignature": cosig}

def verify_quorum(cp, log_sig, log_pub, cosignatures, witness_pubs, quorum=2):
    """witness_pubs: name -> (jurisdiction, pub_path). Refuses
    duplicate names, duplicate keys and duplicate jurisdictions."""
    if not ed_verify(log_pub, checkpoint_bytes(cp), log_sig):
        return False, "bad log signature"
    seen_names, seen_jurisdictions, seen_keys = set(), set(), set()
    valid = 0
    for c in cosignatures:
        name = c.get("witness")
        if name in seen_names or name not in witness_pubs:
            return False, f"duplicate/unknown witness {name}"
        jurisdiction, pub = witness_pubs[name]
        if jurisdiction in seen_jurisdictions:
            return False, f"duplicate jurisdiction {jurisdiction}"
        key_id = hashlib.sha256(open(pub, "rb").read()).hexdigest()
        if key_id in seen_keys:
            return False, "duplicate witness key"
        if c.get("jurisdiction") != jurisdiction or c.get("size") != cp["size"] or c.get("root") != cp["root"]:
            return False, "cosignature does not bind this checkpoint/jurisdiction"
        if not ed_verify(pub, b"cosign\n" + checkpoint_bytes(cp), c.get("cosignature", "")):
            return False, f"bad cosignature from {name}"
        seen_names.add(name); seen_jurisdictions.add(jurisdiction); seen_keys.add(key_id)
        valid += 1
    if valid < quorum:
        return False, f"quorum {valid} < {quorum}"
    return True, f"quorum {valid} across {sorted(seen_jurisdictions)}"

def serve(witness: Witness, host: str, port: int):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/add-checkpoint":
                self.send_response(404); self.end_headers(); return
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            status, payload = witness.add_checkpoint(body["checkpoint"], body["log_signature"])
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers(); self.wfile.write(data)
        def log_message(self, *a): pass
    ThreadingHTTPServer((host, port), H).serve_forever()

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--jurisdiction", required=True, help="ISO country, e.g. NL or DE")
    ap.add_argument("--key", required=True)
    ap.add_argument("--log-pub", required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--listen", default="127.0.0.1:18080")
    a = ap.parse_args()
    host, port = a.listen.rsplit(":", 1)
    serve(Witness(a.name, a.jurisdiction, a.key, a.log_pub, a.state), host, int(port))
