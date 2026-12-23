#!/usr/bin/env python3
"""Real-binary proof for rout-custody-export.py. No mocks of age:
CI installs the pinned age release; this test generates a throwaway
age identity and SSH key, exports fixture runtime envs to both, and
decrypts with each private key separately. A recording shim stands
in for age in exactly one run to prove plaintext travels via stdin
and never argv. The production-recipient run uses the script as-is
(no private keys exist here) and proves stanza count/types plus
that no canary reaches stdout or the ciphertext file.
"""
import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

BUNDLE = Path(__file__).resolve().parent.parent
SCRIPT = BUNDLE / "scripts/rout-custody-export.py"
AGE_BIN = os.environ.get("AGE_BIN") or shutil.which("age")
AGE_KEYGEN_BIN = os.environ.get("AGE_KEYGEN_BIN") or shutil.which("age-keygen")
assert AGE_BIN and Path(AGE_BIN).exists(), "age binary required (AGE_BIN)"
assert AGE_KEYGEN_BIN and Path(AGE_KEYGEN_BIN).exists(), "age-keygen required"

CANARIES = [
    "canary-app-db-password-7f3a",
    "canary-admin-auth-secret-91bc",
    "canary-cron-secret-55e0",
    "canary-quote-value-2d44",
]
FIXTURES = {
    "rout": (
        "PUBLIC_ORIGIN='https://rout.be'\n"
        f"DATABASE_URL='postgres://u:{CANARIES[0]}@host/db?x=$1#frag'\n"
        "ROUT_VAULT_KEK='canary-vault-kek-aa01'\n"
        "EMPTY_OPTIONAL=''\n"
        f"QUOTED=\"{CANARIES[3]}'with-quote\"\n"
    ),
    "admin": (
        "PUBLIC_ORIGIN='https://rout.dlp.li'\n"
        f"BETTER_AUTH_SECRET='{CANARIES[1]}'\n"
        "DATABASE_URL='postgres://admin:other@host/db'\n"
    ),
    "cron": (
        f"CRON_SECRET='{CANARIES[2]}'\n"
        "CLEANUP_ORIGIN='http://127.0.0.1:3000'\n"
    ),
}
EXPECTED = {
    "ROUT_PUBLIC_ORIGIN": "https://rout.be",
    "ROUT_DATABASE_URL": f"postgres://u:{CANARIES[0]}@host/db?x=$1#frag",
    "ROUT_ROUT_VAULT_KEK": "canary-vault-kek-aa01",
    "ROUT_EMPTY_OPTIONAL": "",
    "ROUT_QUOTED": f"{CANARIES[3]}'with-quote",
    "ADMIN_PUBLIC_ORIGIN": "https://rout.dlp.li",
    "ADMIN_BETTER_AUTH_SECRET": CANARIES[1],
    "ADMIN_DATABASE_URL": "postgres://admin:other@host/db",
    "CRON_CRON_SECRET": CANARIES[2],
    "CRON_CLEANUP_ORIGIN": "http://127.0.0.1:3000",
}


def load_module():
    spec = importlib.util.spec_from_file_location("rout_custody", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_fixtures(root: Path) -> dict:
    env = {"ROUT_CUSTODY_ALLOW_NON_ROOT": "1",
           "ROUT_CUSTODY_AGE_BIN": str(Path(AGE_BIN).resolve())}
    for label, text in FIXTURES.items():
        path = root / label / "runtime.env"
        path.parent.mkdir(parents=True)
        path.write_text(text)
        path.chmod(0o600)
        env[f"ROUT_CUSTODY_{'APP' if label == 'rout' else label.upper()}_RUNTIME"] \
            = str(path)
    env["ROUT_CUSTODY_OUTPUT"] = str(root / "custody" / "export.env.age")
    return env


def assert_no_canary(blob, where):
    if isinstance(blob, str):
        blob = blob.encode()
    for canary in CANARIES + ["canary-vault-kek-aa01"]:
        assert canary.encode() not in blob, f"canary leaked into {where}"


def check_markers(stdout: str, ciphertext: bytes, counts=(5, 3, 2)):
    lines = stdout.splitlines()
    assert lines[0] == "ROUT_CUSTODY_BEGIN v1", lines[:2]
    assert (f"counts rout={counts[0]} admin={counts[1]} cron={counts[2]} "
            f"total={sum(counts)}") in lines[1], lines[1]
    digest = hashlib.sha256(ciphertext).hexdigest()
    assert f"sha256={digest} size={len(ciphertext)} recipients=2" in lines[2]
    assert lines[-1] == f"ROUT_CUSTODY_END sha256={digest}", lines[-1]
    chunks = [line.split(" ", 1)[1] for line in lines
              if line.startswith("ROUT_CUSTODY_B64 ")]
    assert chunks and all(len(c) <= 256 for c in chunks)
    assert base64.b64decode("".join(chunks)) == ciphertext, \
        "base64 chunks do not reassemble to the ciphertext file"


def stanza_types(ciphertext: bytes):
    header = ciphertext.split(b"\n---", 1)[0]
    return [line.split()[1].decode() for line in header.splitlines()
            if line.startswith(b"-> ")]


def main():
    tmp = Path(tempfile.mkdtemp(prefix="rout-custody-test-"))
    try:
        # Throwaway dual recipients: age identity + SSH ed25519.
        subprocess.run([AGE_KEYGEN_BIN, "-o", str(tmp / "age.key")],
                       check=True, capture_output=True)
        (tmp / "age.key").chmod(0o600)
        age_pub = [line.split()[-1] for line in
                   (tmp / "age.key").read_text().splitlines()
                   if "public key:" in line][0]
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "",
                        "-f", str(tmp / "ssh.key"), "-q"], check=True)
        ssh_pub = " ".join((tmp / "ssh.key.pub").read_text().split()[:2])
        ssh_fp = subprocess.run(
            ["ssh-keygen", "-lf", str(tmp / "ssh.key.pub")],
            check=True, capture_output=True, text=True).stdout.split()[1]

        env = write_fixtures(tmp)
        saved = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            mod = load_module()
            # Production constants are exactly the pinned recipients.
            assert mod.RECIPIENTS == (
                "age1txx04nrnnka777tp6wmd05ynjxew5229nxt8u3unnfrjzqnqx9cqn6404t",
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF1WVzOO7wkk12RcvRz595"
                "wkkDWpZuEe5UV3WrqCuEKl"), mod.RECIPIENTS
            assert mod.OPERATOR_SSH_FINGERPRINT == \
                "SHA256:SDOMotyuBltBjO1gbzgBPOHxM7VJ4TWBHIqfUj41gfo"
            mod.check_recipients()

            # --- dual-recipient export, decrypt with EACH key alone
            mod.RECIPIENTS = (age_pub, ssh_pub)
            mod.OPERATOR_SSH_FINGERPRINT = ssh_fp
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                assert mod.main() == 0
            stdout = out.getvalue()
            assert_no_canary(stdout, "stdout")
            output = Path(env["ROUT_CUSTODY_OUTPUT"])
            ciphertext = output.read_bytes()
            assert stat.S_IMODE(output.stat().st_mode) == 0o600
            assert stat.S_IMODE(output.parent.stat().st_mode) == 0o700
            assert_no_canary(ciphertext, "ciphertext file")
            assert stanza_types(ciphertext) == ["X25519", "ssh-ed25519"]
            check_markers(stdout, ciphertext)
            for identity in (tmp / "age.key", tmp / "ssh.key"):
                plain = subprocess.run(
                    [AGE_BIN, "--decrypt", "--identity", str(identity),
                     str(output)],
                    check=True, capture_output=True).stdout
                merged = mod.parse_dotenv(plain, "merged")
                assert merged == EXPECTED, (identity, merged)
            print("custody_dual_recipient_decrypt_ok")

            # --- plaintext via stdin, never argv (recording shim)
            shim = tmp / "age-shim"
            shim.write_text(
                "#!/usr/bin/env python3\n"
                "import json,os,pathlib,sys\n"
                "data=sys.stdin.buffer.read()\n"
                f"pathlib.Path({str(tmp / 'shim-argv.json')!r}).write_text("
                "json.dumps(sys.argv))\n"
                f"pathlib.Path({str(tmp / 'shim-stdin.bin')!r}).write_bytes(data)\n"
                "sys.stdout.buffer.write(b'age-encryption.org/v1\\n"
                "-> X25519 shim\\n-> ssh-ed25519 shim\\n--- shim\\npayload\\n')\n")
            shim.chmod(0o755)
            os.environ["ROUT_CUSTODY_AGE_BIN"] = str(shim)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                assert mod.main() == 0
            argv = (tmp / "shim-argv.json").read_text()
            assert_no_canary(argv, "age argv")
            assert json.loads(argv)[1:] == [
                "--encrypt", "--recipient", age_pub,
                "--recipient", ssh_pub], argv
            stdin_plain = (tmp / "shim-stdin.bin").read_bytes()
            assert CANARIES[0].encode() in stdin_plain, \
                "plaintext did not travel via stdin"
            assert_no_canary(out.getvalue(), "shim-run stdout")
            assert_no_canary(output.read_bytes(), "shim ciphertext file")
            os.environ["ROUT_CUSTODY_AGE_BIN"] = env["ROUT_CUSTODY_AGE_BIN"]
            print("custody_stdin_not_argv_ok")

            # --- recipient count != 2 fails closed, output untouched
            before = output.read_bytes()
            mod.RECIPIENTS = (age_pub,)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                assert mod.main() == 1
            assert "ROUT_CUSTODY_BEGIN" not in out.getvalue()
            assert output.read_bytes() == before
            assert_no_canary(out.getvalue() + err.getvalue(), "fail output")
            print("custody_recipient_count_negative_ok")
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

        # --- production recipients, script as-is (subprocess)
        prod_env = {**os.environ, **env}
        proc = subprocess.run([sys.executable, str(SCRIPT)], env=prod_env,
                              capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr
        assert_no_canary(proc.stdout + proc.stderr, "prod-run output")
        ciphertext = Path(env["ROUT_CUSTODY_OUTPUT"]).read_bytes()
        assert_no_canary(ciphertext, "prod ciphertext")
        assert stanza_types(ciphertext) == ["X25519", "ssh-ed25519"], \
            stanza_types(ciphertext)
        check_markers(proc.stdout, ciphertext)
        print("custody_production_recipients_ok")

        # --- missing runtime env fails closed, previous export kept
        Path(env["ROUT_CUSTODY_ADMIN_RUNTIME"]).unlink()
        proc = subprocess.run([sys.executable, str(SCRIPT)], env=prod_env,
                              capture_output=True, text=True)
        assert proc.returncode == 1, proc.stdout
        assert "ROUT_CUSTODY_BEGIN" not in proc.stdout
        assert "ROUT_CUSTODY_B64" not in proc.stdout
        assert_no_canary(proc.stdout + proc.stderr, "missing-env output")
        assert Path(env["ROUT_CUSTODY_OUTPUT"]).read_bytes() == ciphertext
        print("custody_missing_env_negative_ok")

        # --- symlink / wide-mode runtime env refused
        admin = Path(env["ROUT_CUSTODY_ADMIN_RUNTIME"])
        admin.symlink_to(env["ROUT_CUSTODY_APP_RUNTIME"])
        proc = subprocess.run([sys.executable, str(SCRIPT)], env=prod_env,
                              capture_output=True, text=True)
        assert proc.returncode == 1 and "BEGIN" not in proc.stdout
        admin.unlink()
        admin.write_text(FIXTURES["admin"])
        admin.chmod(0o644)
        proc = subprocess.run([sys.executable, str(SCRIPT)], env=prod_env,
                              capture_output=True, text=True)
        assert proc.returncode == 1 and "BEGIN" not in proc.stdout
        assert_no_canary(proc.stdout + proc.stderr, "wide-mode output")
        print("custody_symlink_wide_mode_negative_ok")
        print("custody_ci_ok")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
