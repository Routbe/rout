#!/usr/bin/env python3
"""E2E proof for rout-key-broker + rout-release-gate with EPHEMERAL
CI keys only. Exercises the real musl binaries over real Unix
sockets: SO_PEERCRED allow/deny, typed-only RPC, monotone epoch,
bulk-exfil breaker, seccomp/Landlock status, and the release gate
(reproducible digest + hardware sig + tlog inclusion) incl. every
tamper negative. No production key, socket or host is touched."""
import hashlib, os, socket, stat, struct, subprocess, sys, tempfile, time

BROKER, GATE, ARTIFACT, DIGEST_A, DIGEST_B, GIT_SHA = sys.argv[1:7]
EPOCH = 2  # after the advance-epoch leg below

# --- minimal pure-python Ed25519 verify (RFC 8032 reference math) ---
_b, _q = 256, 2**255 - 19
_l = 2**252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _q - 2, _q) % _q
_I = pow(2, (_q - 1) // 4, _q)
def _H(m): return hashlib.sha512(m).digest()
def _xrecover(y):
    xx = (y * y - 1) * pow(_d * y * y + 1, _q - 2, _q) % _q
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0: x = (x * _I) % _q
    if x % 2 != 0: x = _q - x
    return x
_By = 4 * pow(5, _q - 2, _q) % _q
_B = [_xrecover(_By), _By]
def _edwards(P, Q):
    x1, y1, x2, y2 = P[0], P[1], Q[0], Q[1]
    t = _d * x1 * x2 * y1 * y2 % _q
    return [(x1 * y2 + x2 * y1) * pow(1 + t, _q - 2, _q) % _q,
            (y1 * y2 + x1 * x2) * pow(1 - t, _q - 2, _q) % _q]
def _scalarmult(P, e):
    if e == 0: return [0, 1]
    Q = _scalarmult(P, e // 2); Q = _edwards(Q, Q)
    return _edwards(Q, P) if e & 1 else Q
def _decodeint(s): return int.from_bytes(s, "little")
def _decodepoint(s):
    y = _decodeint(s) & (2**255 - 1)
    x = _xrecover(y)
    if x & 1 != (s[31] >> 7): x = _q - x
    return [x, y]
def ed_verify(pk, msg, sig):
    if len(sig) != 64: return False
    R, A = _decodepoint(sig[:32]), _decodepoint(pk)
    S = _decodeint(sig[32:])
    if S >= _l: return False
    h = _decodeint(_H(sig[:32] + pk + msg))
    return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))

def canon(domain, epoch, fields):
    out = domain + b"\x00" + struct.pack(">Q", epoch)
    for f in fields:
        out += struct.pack(">I", len(f)) + f
    return out

def frame(op, epoch, payload):
    return b"RKB1" + bytes([1, op]) + struct.pack(">Q", epoch) + struct.pack(">H", len(payload)) + payload

def call(sock_path, op, epoch, payload):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5); s.connect(sock_path); s.sendall(frame(op, epoch, payload))
    head = s.recv(3)
    assert len(head) == 3, f"short response {head!r}"
    status, ln = head[0], struct.unpack(">H", head[1:3])[0]
    body = b""
    while len(body) < ln: body += s.recv(ln - len(body))
    s.close()
    return status, body

def start_broker(runtime, extra):
    seeds = os.urandom(128)
    proc = subprocess.Popen(
        [BROKER, "--runtime-dir", runtime, "--expect-uid", str(os.getuid()),
         "--breaker-max", "5", "--epoch", "1"] + extra,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    proc.stdin.write(seeds); proc.stdin.close()
    ready = proc.stdout.readline().decode().strip()
    assert ready.startswith("READY epoch=1 "), ready
    pubs = dict(kv.split("=") for kv in ready.split()[2:])
    return proc, {k: bytes.fromhex(v) for k, v in pubs.items()}

def check(cond, label):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond: sys.exit(1)

tmp = tempfile.mkdtemp(prefix="rkb-ci-")
runtime = os.path.join(tmp, "run")
proc, pubs = start_broker(runtime, [])
try:
    check(stat.S_IMODE(os.stat(runtime).st_mode) == 0o750, "runtime dir 0750")
    for zone in ["identity", "audit", "release", "transparency", "admin"]:
        p = os.path.join(runtime, zone + ".sock")
        check(stat.S_ISSOCK(os.stat(p).st_mode) and stat.S_IMODE(os.stat(p).st_mode) == 0o660,
              f"{zone} socket 0660")
    # READY is printed before lockdown() applies Landlock+seccomp,
    # so poll /proc status until the hardened state is visible
    # (bounded): instant reads race the lockdown and flake.
    status_txt, vmlck = "", []
    for _ in range(100):
        status_txt = open(f"/proc/{proc.pid}/status").read()
        vmlck = [l for l in status_txt.splitlines() if l.startswith("VmLck:")]
        if ("Seccomp:\t2" in status_txt and "NoNewPrivs:\t1" in status_txt
                and vmlck and int(vmlck[0].split()[1]) > 0):
            break
        time.sleep(0.05)
    check("Seccomp:\t2" in status_txt, "seccomp filter mode 2")
    check("NoNewPrivs:\t1" in status_txt, "no_new_privs")
    check(vmlck and int(vmlck[0].split()[1]) > 0,
          f"mlock'ed key page resident (VmLck {vmlck})")

    ident = os.path.join(runtime, "identity.sock")
    audit = os.path.join(runtime, "audit.sock")
    release = os.path.join(runtime, "release.sock")
    tlog = os.path.join(runtime, "transparency.sock")
    admin = os.path.join(runtime, "admin.sock")

    now = int(time.time())
    payload = hashlib.sha256(b"subject").digest() + bytes([1]) + struct.pack(">Q", now + 3600) + os.urandom(16)
    st, sig = call(ident, 0x01, 1, payload)
    msg = canon(b"rout.id.session.v1", 1, [payload[:32], payload[32:33], payload[33:41], payload[41:57]])
    check(st == 0 and ed_verify(pubs["identity"], msg, sig), "identity typed sign verifies")
    check(call(ident, 0x01, 99, payload)[0] == 2, "future epoch refused")
    check(call(ident, 0x02, 1, payload)[0] == 3, "unknown opcode refused (no generic sign)")
    check(call(release, 0x01, 1, payload)[0] == 6, "identity payload on release socket refused")
    bad_aud = payload[:32] + bytes([9]) + payload[33:]
    check(call(ident, 0x01, 1, bad_aud)[0] == 6, "unknown audience refused")
    expired = payload[:33] + struct.pack(">Q", now - 7200) + payload[41:]
    check(call(ident, 0x01, 1, expired)[0] == 6, "expired assertion refused")

    audit_payload = struct.pack(">IQQ", 20261227, 125, 123) + hashlib.sha256(b"head").digest()
    st, sig = call(audit, 0x01, 1, audit_payload)
    msg = canon(b"rout.audit.checkpoint.v1", 1,
                [audit_payload[:4], audit_payload[4:12], audit_payload[12:20], audit_payload[20:52]])
    check(st == 0 and ed_verify(pubs["audit"], msg, sig), "audit typed sign verifies")

    # Bulk-exfil breaker: audit limit 5/window, already used 1.
    codes = [call(audit, 0x01, 1, audit_payload)[0] for _ in range(6)]
    check(codes[:4] == [0, 0, 0, 0] and codes[4:] == [4, 4], f"breaker trips and locks {codes}")
    st, body = call(audit, 0x7f, 1, b"")
    check(st == 0 and body[8] == 1, "status reports tripped breaker")
    st, sig = call(ident, 0x01, 1, payload)
    check(st == 0, "other zone unaffected by audit breaker")

    # Monotone epoch: advance resets breaker, rollback refused.
    check(call(admin, 0x01, 1, struct.pack(">Q", 1))[0] == 7, "epoch rollback/same refused")
    st, body = call(admin, 0x01, 1, struct.pack(">Q", EPOCH))
    check(st == 0 and struct.unpack(">Q", body)[0] == EPOCH, "epoch advance 1->2")
    check(call(audit, 0x01, 1, audit_payload)[0] == 2, "old epoch refused after advance")
    check(call(audit, 0x01, EPOCH, audit_payload)[0] == 0, "breaker reset by epoch advance")

    # --- release gate: ephemeral hardware key + real tlog proof ---
    env = dict(os.environ, ROUT_EPHEMERAL_CI="1")
    seed_path = os.path.join(tmp, "hw.seed")
    out = subprocess.run([GATE, "keygen-ephemeral", "--seed-out", seed_path],
                         capture_output=True, text=True, env=env)
    hw_pub = out.stdout.strip().split("=")[1]
    check(out.returncode == 0 and len(hw_pub) == 64, "ephemeral hardware keygen (CI only)")
    out = subprocess.run([GATE, "sign-ephemeral", "--seed", seed_path, "--epoch", str(EPOCH),
                          "--digest", DIGEST_A, "--git-sha", GIT_SHA],
                         capture_output=True, text=True, env=env)
    kv = dict(l.split("=", 1) for l in out.stdout.strip().splitlines())
    check(out.returncode == 0, "ephemeral hardware sign (CI only)")
    refused = subprocess.run([GATE, "sign-ephemeral", "--seed", seed_path, "--epoch", str(EPOCH),
                              "--digest", DIGEST_A, "--git-sha", GIT_SHA],
                             capture_output=True, text=True,
                             env={k: v for k, v in os.environ.items() if k != "ROUT_EPHEMERAL_CI"})
    check(refused.returncode != 0, "ephemeral sign refused without CI env gate")

    leaf = bytes.fromhex(kv["leaf"])
    leaves = [hashlib.sha256(b"\x00filler" + bytes([i])).digest() for i in range(8)]
    leaves[5] = leaf
    def node(a, b): return hashlib.sha256(b"\x01" + a + b).digest()
    def root_of(ls):
        if len(ls) == 1: return ls[0]
        k = 1
        while k * 2 < len(ls): k *= 2
        return node(root_of(ls[:k]), root_of(ls[k:]))
    def proof_of(ls, idx):
        if len(ls) == 1: return []
        k = 1
        while k * 2 < len(ls): k *= 2
        if idx < k: return proof_of(ls[:k], idx) + [root_of(ls[k:])]
        return proof_of(ls[k:], idx - k) + [root_of(ls[:k])]
    root, proof = root_of(leaves), proof_of(leaves, 5)
    proof_path = os.path.join(tmp, "proof.txt")
    open(proof_path, "w").write("\n".join(p.hex() for p in proof) + "\n")

    st, ck_sig = call(tlog, 0x01, EPOCH, struct.pack(">Q", 8) + root)
    check(st == 0 and ed_verify(pubs["transparency"],
          canon(b"rout.tlog.checkpoint.v1", EPOCH, [struct.pack(">Q", 8), root]), ck_sig),
          "transparency checkpoint sign verifies")

    gate_args = [GATE, "verify", "--artifact", ARTIFACT, "--digest-a", DIGEST_A,
                 "--digest-b", DIGEST_B, "--git-sha", GIT_SHA, "--epoch", str(EPOCH),
                 "--hardware-pubkey", hw_pub, "--hardware-sig", kv["sig"],
                 "--log-pubkey", pubs["transparency"].hex(), "--tree-size", "8",
                 "--checkpoint-root", root.hex(), "--checkpoint-sig", ck_sig.hex(),
                 "--leaf-index", "5", "--proof", proof_path]
    ok = subprocess.run(gate_args, capture_output=True, text=True)
    check(ok.returncode == 0 and "RELEASE GATE PASS" in ok.stdout,
          f"release gate PASS ({ok.stdout.strip()} {ok.stderr.strip()})")

    def tamper(flag, value, label):
        args = list(gate_args); args[args.index(flag) + 1] = value
        r = subprocess.run(args, capture_output=True, text=True)
        check(r.returncode != 0, label)
    flip = lambda h: ("0" if h[0] != "0" else "1") + h[1:]
    tamper("--digest-b", flip(DIGEST_B), "gate refuses divergent reproducible build")
    tamper("--hardware-sig", flip(kv["sig"]), "gate refuses tampered hardware sig")
    tamper("--checkpoint-root", flip(root.hex()), "gate refuses tampered checkpoint root")
    tamper("--checkpoint-sig", flip(ck_sig.hex()), "gate refuses tampered checkpoint sig")
    tamper("--leaf-index", "4", "gate refuses wrong leaf index")
    tamper("--epoch", str(EPOCH + 1), "gate refuses wrong epoch")
    bad_proof = os.path.join(tmp, "bad-proof.txt")
    open(bad_proof, "w").write("\n".join([flip(proof[0].hex())] + [p.hex() for p in proof[1:]]) + "\n")
    tamper("--proof", bad_proof, "gate refuses tampered inclusion proof")
finally:
    proc.terminate()
    err = proc.stderr.read().decode()
    check("landlock_ok" in err and "seccomp_ok" in err, f"landlock+seccomp self-tests ({err.strip()!r})")
    # dumpable=0/coredump_filter=0 are proven in-process by readback
    # (external /proc reads are root-owned once dumpable=0); the
    # broker refuses to serve without the marker. Zeroize of seeds/
    # derived keys is code-level (zeroize on drop), not observable
    # from outside by design.
    check("dumpable_ok coredump_filter=0" in err,
          f"dumpable=0 + coredump_filter=0 readback marker ({err.strip()!r})")

# SO_PEERCRED deny: identity socket bound to a different uid.
runtime2 = os.path.join(tmp, "run2")
proc2, _ = start_broker(runtime2, ["--peer-uid", "identity=999999"])
try:
    st, _ = call(os.path.join(runtime2, "identity.sock"), 0x7f, 1, b"")
    check(st == 5, "SO_PEERCRED wrong-uid peer denied")
    st, _ = call(os.path.join(runtime2, "audit.sock"), 0x7f, 1, b"")
    check(st == 0, "allowed zone still served on same broker")
finally:
    proc2.terminate(); proc2.stderr.read()

print("E2E ALL PASS")
