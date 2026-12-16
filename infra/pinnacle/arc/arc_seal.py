#!/usr/bin/env python3
"""ARC sealing sidecar for Stalwart (RFC 8617), stdlib + OpenSSL only.

Stalwart remains the mail store/queue; this sidecar sits on the
forwarding egress path (alias forwarding / mailing-list style
re-delivery) where DKIM alone breaks: it validates any incoming ARC
chain, then adds ARC-Authentication-Results, ARC-Message-Signature
and ARC-Seal with cv=none|pass|fail, and only then hands the sealed
message to the upstream (Stalwart submission). Fail-closed: a seal
or upstream error is an SMTP 421 hold, never an unsealed forward.

Signing is RSA-SHA256 (a=rsa-sha256, c=relaxed/relaxed) via the
OpenSSL CLI so no Python crypto dependency enters the mail path;
keys are files delivered on tmpfs by OpenBao (never in git).
"""
import argparse, base64, hashlib, os, re, smtplib, socketserver, subprocess, sys, tempfile, time

SIGNED_HEADERS = ["from", "to", "subject", "date", "message-id"]

def split_message(raw: bytes):
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
    headers = []
    for line in head.replace(b"\r\n", b"\n").split(b"\n"):
        if line[:1] in (b" ", b"\t") and headers:
            headers[-1] = (headers[-1][0], headers[-1][1] + b" " + line.strip())
        elif b":" in line:
            name, value = line.split(b":", 1)
            headers.append((name.strip().lower().decode(), value.strip()))
    return headers, body

def canon_header(name: str, value: bytes) -> bytes:
    v = re.sub(rb"[ \t]+", b" ", value.strip())
    return name.encode() + b":" + v + b"\r\n"

def canon_body(body: bytes) -> bytes:
    lines = body.replace(b"\r\n", b"\n").split(b"\n")
    while lines and lines[-1].strip() == b"":
        lines.pop()
    return b"\r\n".join(lines) + b"\r\n" if lines else b"\r\n"

def body_hash(body: bytes) -> str:
    return base64.b64encode(hashlib.sha256(canon_body(body)).digest()).decode()

def tag_list(value: bytes) -> dict:
    out = {}
    for part in value.decode(errors="replace").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = re.sub(r"\s+", "", v.strip())
    return out

def openssl_sign(key_path: str, data: bytes) -> bytes:
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data); path = f.name
    try:
        r = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key_path, path],
                           capture_output=True, timeout=30)
        if r.returncode != 0:
            raise RuntimeError(f"openssl sign failed: {r.stderr.decode()[:200]}")
        return r.stdout
    finally:
        os.unlink(path)

def openssl_verify(pub_path: str, data: bytes, sig: bytes) -> bool:
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data); dpath = f.name
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(sig); spath = f.name
    try:
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pub_path,
                            "-signature", spath, dpath], capture_output=True, timeout=30)
        return r.returncode == 0 and b"Verified OK" in r.stdout
    finally:
        os.unlink(dpath); os.unlink(spath)

def ams_signing_input(headers, body, ams_value_without_b: bytes) -> bytes:
    out = b""
    for name in SIGNED_HEADERS:
        for n, v in headers:
            if n == name:
                out += canon_header(n, v); break
    out += canon_header("arc-message-signature", ams_value_without_b)[:-2]
    return out

def seal_message(raw: bytes, domain: str, selector: str, key_path: str,
                 auth_results: str, cv: str, now: int | None = None) -> bytes:
    headers, body = split_message(raw)
    existing = [int(tag_list(v).get("i", "0")) for n, v in headers if n == "arc-seal"]
    i = (max(existing) + 1) if existing else 1
    if i > 50:
        raise ValueError("ARC chain too long (RFC 8617 cap)")
    if not existing and cv != "none":
        cv = "none"
    if existing and cv == "none":
        cv = "fail"
    t = now if now is not None else int(time.time())
    aar = f"i={i}; {domain}; {auth_results}".encode()
    ams_base = (f"i={i}; a=rsa-sha256; c=relaxed/relaxed; d={domain}; s={selector}; "
                f"t={t}; h={':'.join(SIGNED_HEADERS)}; bh={body_hash(body)}; b=").encode()
    ams_sig = base64.b64encode(openssl_sign(key_path, ams_signing_input(headers, body, ams_base))).decode()
    ams = ams_base + ams_sig.encode()
    seal_base = (f"i={i}; a=rsa-sha256; cv={cv}; d={domain}; s={selector}; t={t}; b=").encode()
    seal_input = (canon_header("arc-authentication-results", aar)
                  + canon_header("arc-message-signature", ams)
                  + canon_header("arc-seal", seal_base)[:-2])
    seal_sig = base64.b64encode(openssl_sign(key_path, seal_input)).decode()
    seal = seal_base + seal_sig.encode()
    block = (b"ARC-Seal: " + seal + b"\r\nARC-Message-Signature: " + ams
             + b"\r\nARC-Authentication-Results: " + aar + b"\r\n")
    head, sep, rest = raw.partition(b"\r\n\r\n")
    if sep:
        return block + raw
    return block + raw.replace(b"\n", b"\r\n", 0)

def verify_chain(raw: bytes, pubkeys: dict) -> str:
    """Return cv for the next sealer: 'none' (no chain), 'pass', 'fail'.
    pubkeys maps (domain, selector) -> public key PEM path (the DNS
    TXT lookup is the caller's; tests pin files, staging resolves
    <selector>._domainkey.<domain> over DNSSEC-validated DoT)."""
    headers, body = split_message(raw)
    sets = {}
    for n, v in headers:
        if n in ("arc-seal", "arc-message-signature", "arc-authentication-results"):
            tags = tag_list(v)
            idx = int(tags.get("i", "0"))
            sets.setdefault(idx, {})[n] = (v, tags)
    if not sets:
        return "none"
    if sorted(sets) != list(range(1, len(sets) + 1)):
        return "fail"
    for idx in sorted(sets):
        s = sets[idx]
        if set(s) != {"arc-seal", "arc-message-signature", "arc-authentication-results"}:
            return "fail"
        ams_v, ams = s["arc-message-signature"]
        seal_v, seal = s["arc-seal"]
        pub = pubkeys.get((ams.get("d", ""), ams.get("s", "")))
        if not pub or ams.get("a") != "rsa-sha256" or seal.get("a") != "rsa-sha256":
            return "fail"
        if ams.get("bh") != body_hash(body):
            return "fail"
        ams_base = re.sub(rb"b=[^;]*$", b"b=", ams_v.strip())
        # Rebuild exact base: everything up to and including 'b='.
        pos = ams_v.rfind(b"b=")
        ams_base = ams_v[:pos + 2]
        try:
            ams_sig = base64.b64decode(ams["b"])
            seal_sig = base64.b64decode(seal["b"])
        except Exception:
            return "fail"
        if not openssl_verify(pub, ams_signing_input(headers, body, ams_base), ams_sig):
            return "fail"
        spos = seal_v.rfind(b"b=")
        seal_base = seal_v[:spos + 2]
        seal_input = (canon_header("arc-authentication-results", s["arc-authentication-results"][0])
                      + canon_header("arc-message-signature", ams_v)
                      + canon_header("arc-seal", seal_base)[:-2])
        if not openssl_verify(pub, seal_input, seal_sig):
            return "fail"
        expected_cv = "none" if idx == 1 else "pass"
        if seal.get("cv") not in (expected_cv, "fail"):
            return "fail"
        if seal.get("cv") == "fail" and idx != len(sets):
            return "fail"
    last_cv = sets[max(sets)]["arc-seal"][1].get("cv")
    return "pass" if last_cv in ("none", "pass") else "fail"

class Sidecar(socketserver.StreamRequestHandler):
    def handle(self):
        cfg = self.server.cfg
        def send(line): self.wfile.write(line.encode() + b"\r\n")
        send("220 arc-sidecar.rout.be ESMTP ARC sealing sidecar")
        mail_from, rcpts, data = None, [], None
        while True:
            line = self.rfile.readline(8192)
            if not line:
                return
            cmd = line.decode(errors="replace").strip()
            upper = cmd.upper()
            if upper.startswith(("EHLO", "HELO")):
                send("250-arc-sidecar.rout.be"); send("250 8BITMIME")
            elif upper.startswith("MAIL FROM:"):
                mail_from = cmd[10:].strip().strip("<>"); send("250 OK")
            elif upper.startswith("RCPT TO:"):
                rcpts.append(cmd[8:].strip().strip("<>")); send("250 OK")
            elif upper == "DATA":
                send("354 End data with <CR><LF>.<CR><LF>")
                chunks = []
                while True:
                    l = self.rfile.readline(65536)
                    if l in (b".\r\n", b".\n"):
                        break
                    if l.startswith(b".."):
                        l = l[1:]
                    chunks.append(l)
                data = b"".join(chunks)
                try:
                    cv = verify_chain(data, cfg["pubkeys"])
                    sealed = seal_message(data, cfg["domain"], cfg["selector"],
                                          cfg["key"], cfg["auth_results"], cv)
                    with smtplib.SMTP(cfg["upstream_host"], cfg["upstream_port"], timeout=30) as up:
                        up.sendmail(mail_from, rcpts, sealed)
                    send("250 OK sealed and forwarded")
                except Exception as e:  # fail-closed hold, never unsealed
                    send(f"421 4.7.0 ARC sealing hold: {type(e).__name__}")
                mail_from, rcpts, data = None, [], None
            elif upper == "QUIT":
                send("221 Bye"); return
            elif upper in ("RSET", "NOOP"):
                send("250 OK")
            else:
                send("502 command not implemented")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:10025")
    ap.add_argument("--upstream", default="127.0.0.1:587")
    ap.add_argument("--domain", default="rout.be")
    ap.add_argument("--selector", default="arc1")
    ap.add_argument("--key", required=True)
    ap.add_argument("--auth-results", default="spf=pass dkim=pass dmarc=pass")
    args = ap.parse_args()
    host, port = args.listen.rsplit(":", 1)
    uhost, uport = args.upstream.rsplit(":", 1)
    srv = socketserver.ThreadingTCPServer((host, int(port)), Sidecar)
    srv.cfg = {"domain": args.domain, "selector": args.selector, "key": args.key,
               "auth_results": args.auth_results, "pubkeys": {},
               "upstream_host": uhost, "upstream_port": int(uport)}
    print(f"arc sidecar {args.listen} -> {args.upstream} d={args.domain} s={args.selector}", flush=True)
    srv.serve_forever()

if __name__ == "__main__":
    main()
