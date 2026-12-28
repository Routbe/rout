#!/usr/bin/env python3
"""E2E proof for rout-key-broker + rout-release-gate with EPHEMERAL
CI keys only. Exercises the real musl binaries over real Unix
sockets: binary canonical length-prefixed frame v2 (no JSON, cap
enforced from the prefix, one frame per connection), SO_PEERCRED
allow/deny, typed-only RPC incl. the kr2 seal/open zone
(allowlisted slots, broker CSPRNG nonce, tamper/swap/allowlist
negatives), provisioning-bundle refusals, monotone epoch,
bulk-exfil breaker, seccomp/Landlock status, and the release gate
(reproducible digest + hardware sig + tlog inclusion) incl. every
tamper negative. The TypeScript client proof against the same
binary is ci/kr2-ts-e2e.ts. No production key, socket or host is
touched."""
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
    body = b"RKB2" + bytes([2, op]) + struct.pack(">Q", epoch) + payload
    return struct.pack(">I", len(body)) + body

def lp(b):
    if isinstance(b, str): b = b.encode()
    return struct.pack(">I", len(b)) + b

def fields_payload(fields):
    return b"".join(lp(f) for f in fields)

def parse_fields(payload):
    out, at = [], 0
    while at < len(payload):
        ln = struct.unpack(">I", payload[at:at+4])[0]
        out.append(payload[at+4:at+4+ln]); at += 4 + ln
    assert at == len(payload), "response fields not exact"
    return out

def recv_exact(s, n):
    body = b""
    while len(body) < n:
        chunk = s.recv(n - len(body))
        assert chunk, "short response"
        body += chunk
    return body

def raw_call(sock_path, data, shutdown=True):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5); s.connect(sock_path); s.sendall(data)
    if shutdown: s.shutdown(socket.SHUT_WR)
    prefix = recv_exact(s, 4)
    ln = struct.unpack(">I", prefix)[0]
    assert 1 <= ln <= 131072, f"response frame len {ln}"
    body = recv_exact(s, ln)
    assert s.recv(1) == b"", "trailing bytes after response frame"
    s.close()
    return body[0], body[1:]

def call(sock_path, op, epoch, payload):
    return raw_call(sock_path, frame(op, epoch, payload))

# Synthetic kr2 slot material (golden-vector shape, never real).
V1, V2 = b"1" * 48, b"2" * 48
def slot_free(name, purpose, prefix):
    return (lp(name) + lp(purpose) + bytes([1, 2]) + lp(V2) + lp(V1) + lp(prefix))
def slot_ctx(name, purpose, padding, schema, table, column):
    return (lp(name) + lp(purpose) + bytes([2, 2]) + lp(V2) + lp(V1)
            + bytes([padding]) + struct.pack(">I", schema) + lp(table) + lp(column))
def slot_pepper(name, label):
    return lp(name) + lp(label) + bytes([3, 2]) + lp(V2) + lp(V1)
def slot_blind(name, purpose, table, column, norm):
    return (lp(name) + lp(purpose) + bytes([4, 2]) + lp(V2) + lp(V1)
            + lp(table) + lp(column) + bytes([norm]))
def provisioning(seeds=None, slots=None):
    if seeds is None: seeds = os.urandom(128)
    if slots is None:
        slots = [slot_free("SUBSCRIBER_ENCRYPTION_KEY", "rout-subscriber-aes", "subscriber:"),
                 slot_ctx("SUBSCRIBER_EMAIL_CTX", "rout-subscriber-aes", 1, 1, "subscribers", "email_enc"),
                 slot_ctx("SUBSCRIBER_EMAIL_CTX_FIXED", "rout-subscriber-aes", 2, 1, "subscribers", "email_enc"),
                 slot_pepper("SUBSCRIBER_PEPPER", "rout-subscriber-hash"),
                 slot_blind("SUBSCRIBER_EMAIL_BLIND", "rout-subscriber-hash",
                            "subscribers", "email_hash", 1)]
    body = b"RKB2PROV" + lp(seeds) + bytes([len(slots)]) + b"".join(slots)
    return struct.pack(">I", len(body)) + body

def start_broker(runtime, extra, breaker="5"):
    proc = subprocess.Popen(
        [BROKER, "--runtime-dir", runtime, "--expect-uid", str(os.getuid()),
         "--breaker-max", breaker, "--epoch", "1"] + extra,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    proc.stdin.write(provisioning()); proc.stdin.close()
    ready = proc.stdout.readline().decode().strip()
    assert ready.startswith("READY epoch=1 "), ready
    kv = dict(part.split("=", 1) for part in ready.split()[2:])
    assert kv.pop("kr2_slots") == "5", ready
    return proc, {k: bytes.fromhex(v) for k, v in kv.items()}

def check(cond, label):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond: sys.exit(1)

tmp = tempfile.mkdtemp(prefix="rkb-ci-")
runtime = os.path.join(tmp, "run")
proc, pubs = start_broker(runtime, [])
try:
    check(stat.S_IMODE(os.stat(runtime).st_mode) == 0o750, "runtime dir 0750")
    for zone in ["identity", "audit", "release", "transparency", "admin", "kr2"]:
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

    # --- kr2 zone on its own instance (breaker budget for legs) ---
    runtime_kr2 = os.path.join(tmp, "run-kr2")
    proc_kr2, _ = start_broker(runtime_kr2, [], breaker="50")
    try:
        kr2 = os.path.join(runtime_kr2, "kr2.sock")
        ident_kr2 = os.path.join(runtime_kr2, "identity.sock")
        seal_f = ["SUBSCRIBER_ENCRYPTION_KEY", "rout-subscriber-aes",
                  "subscriber:owner-a:root", "ann@example.org"]
        st, body = call(kr2, 0x11, 1, fields_payload(seal_f))
        kid, ct, iv = [f.decode() for f in parse_fields(body)]
        check(st == 0 and kid == "v2" and ct.startswith("kr2.v2.s1."),
              "kr2 free-form seal via broker")
        st, body = call(kr2, 0x12, 1, fields_payload(seal_f[:3] + [ct, iv]))
        okid, pt, rewrap = parse_fields(body)
        check(st == 0 and okid == b"v2" and pt == b"ann@example.org" and rewrap == b"\x00",
              "kr2 free-form open via broker")
        # Broker CSPRNG nonce: same tuple seals differently.
        st, body2 = call(kr2, 0x11, 1, fields_payload(seal_f))
        _, ct2, iv2 = [f.decode() for f in parse_fields(body2)]
        check(st == 0 and iv2 != iv and ct2 != ct, "kr2 seal nonce is broker-drawn CSPRNG")
        # Tamper / swap / allowlist negatives.
        import base64 as _b64
        raw = bytearray(_b64.b64decode(ct.split(".s1.")[1])); raw[0] ^= 1
        tampered = "kr2.v2.s1." + _b64.b64encode(bytes(raw)).decode()
        check(call(kr2, 0x12, 1, fields_payload(seal_f[:3] + [tampered, iv]))[0] == 8,
              "kr2 tampered ciphertext refused (crypto mismatch)")
        check(call(kr2, 0x12, 1, fields_payload(
            [seal_f[0], seal_f[1], "subscriber:owner-b:root", ct, iv]))[0] == 8,
              "kr2 AAD swap refused")
        check(call(kr2, 0x11, 1, fields_payload(
            [seal_f[0], "other-purpose", seal_f[2], "x"]))[0] == 9,
              "kr2 non-allowlisted purpose refused")
        check(call(kr2, 0x11, 1, fields_payload(
            [seal_f[0], seal_f[1], "admin:owner-a:root", "x"]))[0] == 9,
              "kr2 AAD outside allowlisted prefix refused")
        check(call(kr2, 0x11, 1, fields_payload(seal_f + ["nonce-smuggle"]))[0] == 6,
              "kr2 extra field (smuggled nonce) refused by schema")
        check(call(kr2, 0x01, 1, b"\x00" * 8)[0] == 3,
              "sign opcode on kr2 socket refused")
        check(call(ident_kr2, 0x11, 1, fields_payload(seal_f))[0] == 3,
              "kr2 opcode on identity socket refused")
        # Context seal/open + swap negatives.
        ctx_f = ["SUBSCRIBER_EMAIL_CTX", "rout-subscriber-aes", b"\x01",
                 struct.pack(">I", 1), "subscribers", "email_enc",
                 "row-1", "owner-a", "ann@example.org"]
        st, body = call(kr2, 0x13, 1, fields_payload(ctx_f))
        kid, cct, civ = [f.decode() for f in parse_fields(body)]
        check(st == 0 and kid == "v2", "kr2 context seal via broker")
        st, body = call(kr2, 0x14, 1, fields_payload(ctx_f[:-1] + [cct, civ]))
        check(st == 0 and parse_fields(body)[1] == b"ann@example.org",
              "kr2 context open via broker")
        swapped = list(ctx_f[:-1]); swapped[6] = "row-2"
        check(call(kr2, 0x14, 1, fields_payload(swapped + [cct, civ]))[0] == 8,
              "kr2 context row swap refused")
        swapped = list(ctx_f[:-1]); swapped[4] = "members"
        check(call(kr2, 0x14, 1, fields_payload(swapped + [cct, civ]))[0] == 9,
              "kr2 context table outside template refused (allowlist)")

        # Typed blind index + legacy pepper candidates.
        import hmac as _hmac
        blind_f = ["SUBSCRIBER_EMAIL_BLIND", "rout-subscriber-hash", "ann@example.org"]
        st, body = call(kr2, 0x15, 1, fields_payload(blind_f))
        bkid, bindex = parse_fields(body)
        check(st == 0 and bkid == b"v2" and len(bindex) == 32,
              "blind index via broker (kid + 32B)")
        st, body = call(kr2, 0x15, 1, fields_payload(
            [blind_f[0], blind_f[1], "  Ann@Example.ORG "]))
        check(st == 0 and parse_fields(body)[1] == bindex,
              "blind index normalization inside broker (case/space fold)")
        st, body = call(kr2, 0x15, 1, fields_payload(
            [blind_f[0], blind_f[1], "bob@example.org"]))
        check(st == 0 and parse_fields(body)[1] != bindex,
              "blind index separates values")
        check(call(kr2, 0x15, 1, fields_payload(
            [blind_f[0], "other-purpose", blind_f[2]]))[0] == 9,
              "blind index non-allowlisted purpose refused")
        check(call(kr2, 0x15, 1, fields_payload(
            ["SUBSCRIBER_ENCRYPTION_KEY", "rout-subscriber-aes", blind_f[2]]))[0] == 9,
              "seal slot cannot be probed as blind oracle (kind mismatch)")
        check(call(kr2, 0x15, 1, fields_payload(
            [blind_f[0], blind_f[1], "not-an-email"]))[0] == 6,
              "blind index invalid email shape refused")
        check(call(ident_kr2, 0x15, 1, fields_payload(blind_f))[0] == 3,
              "blind opcode on identity socket refused")
        pepper_f = ["SUBSCRIBER_PEPPER", "rout-subscriber-hash", "ann@example.org"]
        st, body = call(kr2, 0x16, 1, fields_payload(pepper_f))
        pf = parse_fields(body)
        want_v2 = _hmac.new(b"rout-subscriber-hash-v2:" + V2,
                            b"ann@example.org", hashlib.sha256).digest()
        want_v1 = _hmac.new(b"rout-subscriber-hash-v1:" + V1,
                            b"ann@example.org", hashlib.sha256).digest()
        check(st == 0 and pf == [b"v2", want_v2, b"v1", want_v1],
              "pepper candidates byte-identical to legacy TS HMAC, current first")
        check(bindex != want_v2, "blind index domain-separated from pepper hash")
        check(call(kr2, 0x16, 1, fields_payload(
            [pepper_f[0], "rout-other-hash", pepper_f[2]]))[0] == 9,
              "pepper non-allowlisted label refused")
        check(call(kr2, 0x16, 1, fields_payload(pepper_f + ["extra"]))[0] == 6,
              "pepper extra field refused by schema")
        # Framing negatives: oversize prefix refused without a body,
        # trailing byte, bad magic.
        check(raw_call(kr2, struct.pack(">I", 131073))[0] == 1,
              "oversize frame prefix refused from prefix alone")
        check(raw_call(kr2, frame(0x7f, 1, b"") + b"\x00")[0] == 1,
              "trailing byte after frame refused, nothing dispatched")
        bad = bytearray(frame(0x7f, 1, b"")); bad[4] = 0x58
        check(raw_call(kr2, bytes(bad))[0] == 1, "bad magic refused")
        check(call(kr2, 0x7f, 1, b"")[0] == 0, "kr2 status after framing negatives")
    finally:
        proc_kr2.terminate(); proc_kr2.stderr.read()


    # --- IPC slowloris / burst stress on its own instance ---
    # One stalled or drip-feeding peer must never block other
    # zones or peers (the old blocking handle() froze all zones
    # for the full read timeout per slowloris connection).
    runtime_stress = os.path.join(tmp, "run-stress")
    proc_stress, _ = start_broker(runtime_stress, [], breaker="10000")
    try:
        s_kr2 = os.path.join(runtime_stress, "kr2.sock")
        s_ident = os.path.join(runtime_stress, "identity.sock")
        # Burst: 32 concurrent status calls across two zones
        # (16/zone = exactly the per-zone conn limit).
        import threading
        burst_results = []
        def burst_one(n):
            try:
                st, _ = call(s_kr2 if n % 2 else s_ident, 0x7f, 1, b"")
                burst_results.append(st)
            except Exception as e:  # noqa: BLE001 - recorded, asserted below
                burst_results.append(repr(e))
        t0 = time.time()
        threads = [threading.Thread(target=burst_one, args=(n,)) for n in range(32)]
        for t in threads: t.start()
        for t in threads: t.join(timeout=10)
        burst_s = time.time() - t0
        check(burst_results == [0] * 32 and burst_s < 5,
              f"burst 32 concurrent status ok in {burst_s:.2f}s {burst_results}")
        # Stalled: fill the kr2 per-zone table (16) with partial
        # frames; identity and a 17th kr2 peer prove the bound.
        stalled = []
        for _ in range(16):
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.settimeout(5); c.connect(s_kr2); c.sendall(b"\x00\x00")
            stalled.append(c)
        t0 = time.time()
        st, _ = call(s_ident, 0x7f, 1, b"")
        legit_s = time.time() - t0
        check(st == 0 and legit_s < 1,
              f"identity served in {legit_s:.3f}s with 16 stalled kr2 peers")
        over = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        over.settimeout(5); over.connect(s_kr2)
        over.sendall(frame(0x7f, 1, b""))
        try:
            over_got = over.recv(64)
        except ConnectionResetError:
            over_got = b""
        check(over_got == b"", "17th kr2 connection over per-zone limit closed, no dispatch")
        over.close()
        # Idle deadline frees stalled slots (~500 ms).
        stalled[0].settimeout(3)
        try:
            eof = stalled[0].recv(64)
        except ConnectionResetError:
            eof = b""
        check(eof == b"", "stalled peer closed by idle deadline")
        for c in stalled: c.close()
        st, _ = call(s_kr2, 0x7f, 1, b"")
        check(st == 0, "kr2 serves again after stalled slots freed")
        # Drip-feed: 1 byte / 150 ms resets idle but the 2 s
        # absolute deadline still kills it; legit traffic flows.
        drip = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        drip.settimeout(5); drip.connect(s_kr2)
        drip_frame = frame(0x7f, 1, b"")
        t0 = time.time(); sent = 0; drip_closed = False
        while time.time() - t0 < 4:
            try:
                drip.sendall(drip_frame[sent:sent + 1]); sent += 1
            except (BrokenPipeError, ConnectionResetError):
                drip_closed = True; break
            if sent == 3:
                st, _ = call(s_ident, 0x7f, 1, b"")
                check(st == 0, "identity served during drip-feed")
            drip.settimeout(0.15)
            try:
                if drip.recv(64) == b"":
                    drip_closed = True; break
            except socket.timeout:
                pass
            except ConnectionResetError:
                drip_closed = True; break
        drip_s = time.time() - t0
        check(drip_closed and 1.5 < drip_s < 3.5,
              f"drip-feed killed by absolute deadline at {drip_s:.2f}s")
        drip.close()
    finally:
        proc_stress.terminate(); proc_stress.stderr.read()

    # Provisioning refusals: duplicate slot, trailing bytes,
    # kid/material shape mismatch all refuse startup.
    for label, bundle in [
        ("duplicate slot", provisioning(slots=[
            slot_free("A", "p", "x:"), slot_free("A", "p", "x:")])),
        ("trailing bytes", provisioning() + b"\x00"),
        ("v2 without previous", provisioning(slots=[
            lp("A") + lp("p") + bytes([1, 2]) + lp(V2) + lp(b"") + lp("x:")])),
        ("bad magic", struct.pack(">I", 8) + b"RKB1PROV"),
    ]:
        rt = os.path.join(tmp, "run-bad-" + label.replace(" ", "-"))
        proc_bad = subprocess.Popen(
            [BROKER, "--runtime-dir", rt, "--expect-uid", str(os.getuid())],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        _, err = proc_bad.communicate(bundle, timeout=10)
        check(proc_bad.returncode != 0, f"provisioning {label} refuses startup")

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
proc2, _ = start_broker(runtime2, ["--peer-uid", "identity=999999",
                                   "--peer-uid", "kr2=999999"])
try:
    st, _ = call(os.path.join(runtime2, "identity.sock"), 0x7f, 1, b"")
    check(st == 5, "SO_PEERCRED wrong-uid peer denied")
    st, _ = call(os.path.join(runtime2, "kr2.sock"), 0x7f, 1, b"")
    check(st == 5, "SO_PEERCRED wrong-uid peer denied on kr2 socket")
    st, _ = call(os.path.join(runtime2, "audit.sock"), 0x7f, 1, b"")
    check(st == 0, "allowed zone still served on same broker")
finally:
    proc2.terminate(); proc2.stderr.read()

print("E2E ALL PASS")
