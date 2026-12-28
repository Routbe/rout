#!/usr/bin/env python3
"""Cold-boot TPM2 provisioning proof against swtpm (CI only).

HONEST LABEL: swtpm is a software TPM. This proves the FLOW --
seal bundle key K to a PCR policy (7+11+14, the design PCRs in
deploy/COLD-BOOT-UNLOCK.md), PCR-check, unseal, decrypt the
provisioning bundle in RAM, pipe it to the broker stdin fd,
broker serves; wrong PCR refuses unseal and no broker starts.
It does NOT prove hardware trust: production requires a physical
TPM2 (or staging-proven vTPM) on the target host class, signed
PCR policy, and the 2-of-3 share ceremony, each its own GO.
Ephemeral synthetic material only; no production key/host.

Usage: cold-boot-swtpm.py <path-to-rout-key-broker>
Requires: swtpm, tpm2-tools, python3-cryptography (CI apt).
"""
import hashlib
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

BROKER = sys.argv[1] if len(sys.argv) > 1 else None
if not BROKER:
    raise SystemExit("usage: cold-boot-swtpm.py <rout-key-broker>")
if os.getuid() == 0:
    raise SystemExit("broker refuses root; run as non-root (CI runner)")
for tool in ("swtpm", "tpm2_startup", "tpm2_pcrextend", "tpm2_create",
             "tpm2_load", "tpm2_unseal", "tpm2_policypcr"):
    if not shutil.which(tool):
        raise SystemExit(f"missing required tool: {tool} (CI apt install)")
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    raise SystemExit("missing python3-cryptography (CI apt install)")

passes = 0


def check(cond, label):
    global passes
    if not cond:
        raise SystemExit(f"FAIL {label}")
    passes += 1
    print(f"PASS {label}")


def lp(b):
    if isinstance(b, str):
        b = b.encode()
    return struct.pack(">I", len(b)) + b


def provisioning_bundle():
    seeds = secrets.token_bytes(128)
    slot = (lp("SUBSCRIBER_ENCRYPTION_KEY_PEPPER")
            + lp("rout-subscriber-hash") + bytes([3, 2])
            + lp(b"2" * 48) + lp(b"1" * 48))
    body = b"RKB2PROV" + lp(seeds) + bytes([1]) + slot
    return struct.pack(">I", len(body)) + body


def main():
    tmp = tempfile.mkdtemp(prefix="rout-cold-boot-swtpm-")
    env = dict(os.environ)
    # swtpm TCTI, not mssim: mssim speaks the IBM/MS simulator
    # platform protocol to port+1, which is swtpm's ctrl channel
    # and refuses MS_SIM_NV_ON (CI-proven failure).
    env["TPM2TOOLS_TCTI"] = "swtpm:host=127.0.0.1,port=23211"
    swtpm = None
    broker = None
    try:
        state = os.path.join(tmp, "tpmstate")
        os.makedirs(state)
        swtpm = subprocess.Popen(
            ["swtpm", "socket", "--tpmstate", f"dir={state}",
             "--server", "type=tcp,port=23211,bindaddr=127.0.0.1",
             "--ctrl", "type=tcp,port=23212,bindaddr=127.0.0.1",
             "--tpm2", "--flags", "not-need-init",
             "--log", "level=0"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        # Wait for the TPM command port.
        deadline = time.time() + 15
        while True:
            if swtpm.poll() is not None:
                raise SystemExit(f"swtpm exited: {swtpm.stderr.read()}")
            try:
                with socket.create_connection(("127.0.0.1", 23211), 1):
                    break
            except OSError:
                if time.time() > deadline:
                    raise SystemExit("swtpm port timeout")
                time.sleep(0.2)
        check(True, "swtpm up (software TPM, flow proof only)")

        def tpm(*args, expect_ok=True):
            r = subprocess.run(args, cwd=tmp, env=env, capture_output=True,
                               text=True, timeout=60)
            if expect_ok and r.returncode != 0:
                raise SystemExit(f"{' '.join(args)} failed: {r.stderr.strip()}")
            return r

        tpm("tpm2_startup", "-c")
        check(True, "tpm2_startup clear")

        # Simulate the measured boot state the design binds:
        # PCR7 Secure Boot state, PCR11 UKI, PCR14 shim policy.
        for pcr, label in ((7, "secure-boot"), (11, "uki"), (14, "shim")):
            digest = hashlib.sha256(
                f"rout-ci-measured-{label}-v1".encode()).hexdigest()
            tpm("tpm2_pcrextend", f"{pcr}:sha256={digest}")
        out = tpm("tpm2_pcrread", "sha256:7,11,14").stdout
        print(out.strip())
        import re as _re
        pcrs = dict(_re.findall(r"(?m)^\s*(7|11|14)\s*:\s*0x([0-9A-Fa-f]+)", out))
        check(len(pcrs) == 3 and all(
            len(v) == 64 and set(v) != {"0"} for v in pcrs.values()),
            "PCR 7+11+14 extended and read back (non-zero digests)")

        tpm("tpm2_createprimary", "-C", "o", "-g", "sha256", "-G", "ecc256",
            "-c", "primary.ctx")
        # Policy digest for the current (enrolled) PCR values:
        # trial session (no --policy-session) + -L writes the
        # digest; -f would be an expected-PCR input file.
        tpm("tpm2_startauthsession", "-S", "session.dat")
        tpm("tpm2_policypcr", "-S", "session.dat", "-l", "sha256:7,11,14",
            "-L", "policy.digest")
        tpm("tpm2_flushcontext", "session.dat")
        check(os.path.getsize(os.path.join(tmp, "policy.digest")) == 32,
              "PCR policy digest created (sha256)")

        # Seal bundle key K (32B) to the PCR policy. The bundle
        # itself is AES-256-GCM under K; no naked KEK on disk:
        # at rest there is only seal.pub/priv + nonce||ciphertext.
        key = secrets.token_bytes(32)
        bundle = provisioning_bundle()
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(key).encrypt(
            nonce, bundle, b"rout-cold-boot-bundle-v1")
        with open(os.path.join(tmp, "bundle.enc"), "wb") as f:
            f.write(nonce + ciphertext)
        with open(os.path.join(tmp, "k.bin"), "wb") as f:
            f.write(key)
        tpm("tpm2_create", "-C", "primary.ctx", "-g", "sha256",
            "-u", "seal.pub", "-r", "seal.priv", "-L", "policy.digest",
            "-i", "k.bin")
        os.remove(os.path.join(tmp, "k.bin"))
        # swtpm object-context memory is small (CI: TPM_RC_OBJECT_
        # MEMORY 0x902 on load): flush transient objects/sessions;
        # primary.ctx context reloads the parent on load.
        tpm("tpm2_flushcontext", "--transient-object")
        tpm("tpm2_flushcontext", "--loaded-session")
        tpm("tpm2_load", "-C", "primary.ctx", "-u", "seal.pub",
            "-r", "seal.priv", "-c", "seal.ctx")
        check(True, "bundle key sealed to PCR 7+11+14 policy, K file removed")

        def unseal():
            tpm("tpm2_startauthsession", "--policy-session", "-S", "session.dat")
            tpm("tpm2_policypcr", "-S", "session.dat", "-l", "sha256:7,11,14")
            r = tpm("tpm2_unseal", "-c", "seal.ctx",
                    "-p", "session:session.dat", "-o", "k.out",
                    expect_ok=False)
            tpm("tpm2_flushcontext", "session.dat", expect_ok=False)
            return r

        r = unseal()
        check(r.returncode == 0, "unseal under enrolled PCRs succeeds")
        with open(os.path.join(tmp, "k.out"), "rb") as f:
            key_out = f.read()
        check(hashlib.sha256(key_out).digest() == hashlib.sha256(key).digest(),
              "unsealed K matches sealed K (hash compare)")
        os.remove(os.path.join(tmp, "k.out"))

        # Decrypt bundle in RAM, pipe to broker stdin fd exactly
        # as the production helper would. Bundle never on disk.
        enc = open(os.path.join(tmp, "bundle.enc"), "rb").read()
        bundle_out = AESGCM(key_out).decrypt(
            enc[:12], enc[12:], b"rout-cold-boot-bundle-v1")
        check(bundle_out == bundle, "bundle decrypts under unsealed K")
        runtime = os.path.join(tmp, "run")
        broker = subprocess.Popen(
            [BROKER, "--runtime-dir", runtime,
             "--expect-uid", str(os.getuid()), "--epoch", "1"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE)
        broker.stdin.write(bundle_out)
        broker.stdin.close()
        ready = broker.stdout.readline().decode()
        check(ready.startswith("READY ") and "kr2_slots=1" in ready,
              f"broker READY from stdin-fd bundle ({ready.strip()[:40]})")
        # Wait for lockdown marker on stderr (nonblocking drain).
        os.set_blocking(broker.stderr.fileno(), False)
        err = ""
        deadline = time.time() + 10
        while "seccomp_ok" not in err and time.time() < deadline:
            if broker.poll() is not None:
                break
            try:
                chunk = broker.stderr.read()
                if chunk:
                    err += chunk.decode(errors="ignore")
            except BlockingIOError:
                pass
            time.sleep(0.05)
        check("seccomp_ok" in err, "broker lockdown complete (seccomp_ok)")

        # Typed pepper RPC over the kr2 socket proves the unsealed
        # provisioning is live, not just parsed.
        def frame(opcode, payload):
            body = b"RKB2" + bytes([2, opcode]) + struct.pack(">Q", 1) + payload
            return struct.pack(">I", len(body)) + body

        payload = (lp("SUBSCRIBER_ENCRYPTION_KEY_PEPPER")
                   + lp("rout-subscriber-hash") + lp("ann@example.org"))
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(os.path.join(runtime, "kr2.sock"))
            s.sendall(frame(0x16, payload))
            data = b""
            while len(data) < 4 or len(data) < 4 + struct.unpack(">I", data[:4])[0]:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        check(len(data) > 5 and data[4] == 0,
              "pepper RPC serves after cold-boot unseal (status ok)")
        broker.terminate()
        broker.wait(timeout=10)
        broker = None
        check(True, "broker stopped cleanly")

        # Negative: tamper PCR7 (evil-maid boot chain). Unseal
        # must refuse; in production the helper then exits
        # non-zero and no broker starts with partial material.
        digest = hashlib.sha256(b"rout-ci-tampered-boot").hexdigest()
        tpm("tpm2_pcrextend", f"7:sha256={digest}")
        r = unseal()
        check(r.returncode != 0,
              "wrong PCR refuses unseal (policy fail, fail-closed)")
        check(not os.path.exists(os.path.join(tmp, "k.out")),
              "no K material produced under wrong PCR")

        print(f"COLD-BOOT SWTPM ALL PASS ({passes} checks) "
              "[swtpm flow proof only; production requires physical TPM2]")
    finally:
        if broker is not None:
            broker.kill()
        if swtpm is not None:
            swtpm.terminate()
            try:
                swtpm.wait(timeout=10)
            except subprocess.TimeoutExpired:
                swtpm.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
