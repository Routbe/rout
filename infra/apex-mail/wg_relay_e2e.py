#!/usr/bin/env python3
"""WireGuard relay SMTP e2e in CI network namespaces (sudo): client ->
relay:2525 -> PROXY v2 -> WireGuard tunnel -> mail-side SMTP sink:25.
Tunnel down = 421 hold, never fallback. Real wg kernel interfaces;
Stalwart itself is proven by mail-stalwart.yml (#121), this proves the
relay leg + PROXY v2 client-IP preservation. GAP: real relay IP/PTR/
port-25 reputation is staging (dc4-a answer or relay decision)."""
import os, socket, subprocess, sys, tempfile, time

def run(*a, check=True):
    r = subprocess.run(a, capture_output=True, text=True, timeout=60)
    if check and r.returncode:
        raise SystemExit(f"FATAL {' '.join(a)}: {r.stderr[-600:]}")
    return r

SINK = r'''
import socket, struct, sys, traceback
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("10.99.0.2", 25)); srv.listen(5)
while True:
    conn, _ = srv.accept(); f = conn.makefile("rb")
    sig = f.read(12)
    if sig != b"\r\n\r\n\x00\r\nQUIT\n":
        conn.close(); continue
    ver_cmd, fam, length = struct.unpack("!BBH", f.read(4))
    payload = f.read(length)
    src = ".".join(str(b) for b in payload[0:4])
    conn.sendall(b"220 mx1.rout.be ESMTP\r\n")
    data = b""
    while True:
        chunk = f.readline()
        if not chunk: break
        data += chunk
        if chunk.startswith((b"EHLO", b"HELO")): conn.sendall(b"250 mx1.rout.be\r\n")
        elif chunk.startswith((b"MAIL", b"RCPT")): conn.sendall(b"250 ok\r\n")
        elif chunk.startswith(b"DATA"): conn.sendall(b"354 go\r\n")
        elif chunk.strip() == b".":
            conn.sendall(b"250 queued\r\n"); break
    if b"via wireguard" in data:
        open(sys.argv[1], "w").write(f"proxy_src={src}\n" + data.decode(errors="replace"))
    conn.close()
'''

RELAY = r'''
import socket, struct, sys, traceback
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 2525)); srv.listen(5)
while True:
    conn, addr = srv.accept()
    try:
        up = socket.create_connection(("10.99.0.2", 25), timeout=5)
    except Exception:
        traceback.print_exc(); sys.stderr.flush()
        conn.sendall(b"421 tunnel down, queue hold, no fallback\r\n")
        conn.close(); continue
    src = socket.inet_aton(addr[0]); dst = socket.inet_aton("172.31.0.2")
    payload = src + dst + struct.pack("!HH", addr[1], 2525)
    up.sendall(b"\r\n\r\n\x00\r\nQUIT\n" + struct.pack("!BBH", 0x21, 0x11, len(payload)) + payload)
    import threading
    def pump(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d: break
                b.sendall(d)
        except Exception: pass
        try: b.shutdown(socket.SHUT_WR)
        except Exception: pass
    threading.Thread(target=pump, args=(conn, up), daemon=True).start()
    pump(up, conn)
    conn.close(); up.close()
'''

def main():
    td = tempfile.mkdtemp(prefix="apex-wg-")
    open(f"{td}/sink.py", "w").write(SINK)
    open(f"{td}/relay.py", "w").write(RELAY)
    procs = []
    try:
        for ns in ("apex-relay", "apex-mail"):
            run("sudo", "ip", "netns", "del", ns, check=False)
            run("sudo", "ip", "netns", "add", ns)
            run("sudo", "ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
        # host <-> relay veth (public side)
        run("sudo", "ip", "link", "del", "apex-veth0", check=False)
        run("sudo", "ip", "link", "add", "apex-veth0", "type", "veth",
            "peer", "name", "apex-veth1")
        run("sudo", "ip", "link", "set", "apex-veth1", "netns", "apex-relay")
        run("sudo", "ip", "addr", "add", "172.31.0.1/30", "dev", "apex-veth0")
        run("sudo", "ip", "link", "set", "apex-veth0", "up")
        run("sudo", "ip", "netns", "exec", "apex-relay", "ip", "addr",
            "add", "172.31.0.2/30", "dev", "apex-veth1")
        run("sudo", "ip", "netns", "exec", "apex-relay", "ip", "link",
            "set", "apex-veth1", "up")
        # underlay veth relay <-> mail (WG endpoint transport)
        run("sudo", "ip", "link", "add", "apex-u0", "type", "veth",
            "peer", "name", "apex-u1")
        run("sudo", "ip", "link", "set", "apex-u0", "netns", "apex-relay")
        run("sudo", "ip", "link", "set", "apex-u1", "netns", "apex-mail")
        for ns, dev, ip in (("apex-relay", "apex-u0", "10.98.0.1/30"),
                            ("apex-mail", "apex-u1", "10.98.0.2/30")):
            run("sudo", "ip", "netns", "exec", ns, "ip", "addr", "add",
                ip, "dev", dev)
            run("sudo", "ip", "netns", "exec", ns, "ip", "link", "set",
                dev, "up")
        # WireGuard interfaces + keys (generated in-namespace)
        keys = {}
        for ns, wgip in (("apex-relay", "10.99.0.1/30"),
                         ("apex-mail", "10.99.0.2/30")):
            priv = run("sudo", "ip", "netns", "exec", ns, "wg", "genkey").stdout.strip()
            pub = subprocess.run(["wg", "pubkey"], input=priv,
                                 capture_output=True, text=True).stdout.strip()
            keys[ns] = (priv, pub)
            run("sudo", "ip", "netns", "exec", ns, "ip", "link", "add",
                "wg0", "type", "wireguard")
            run("sudo", "ip", "netns", "exec", ns, "ip", "addr", "add",
                wgip, "dev", "wg0")
            kf = f"{td}/{ns}.key"; open(kf, "w").write(priv)
            run("sudo", "ip", "netns", "exec", ns, "wg", "set", "wg0",
                "private-key", kf, "listen-port", "51820")
            run("sudo", "ip", "netns", "exec", ns, "ip", "link", "set",
                "wg0", "up")
        run("sudo", "ip", "netns", "exec", "apex-relay", "wg", "set", "wg0",
            "peer", keys["apex-mail"][1], "endpoint", "10.98.0.2:51820",
            "allowed-ips", "10.99.0.2/32", "persistent-keepalive", "1")
        run("sudo", "ip", "netns", "exec", "apex-mail", "wg", "set", "wg0",
            "peer", keys["apex-relay"][1], "endpoint", "10.98.0.1:51820",
            "allowed-ips", "10.99.0.1/32", "persistent-keepalive", "1")
        hs = ""
        for _ in range(30):
            hs = run("sudo", "ip", "netns", "exec", "apex-relay", "wg",
                     "show", "wg0", "latest-handshakes").stdout
            if hs.split() and hs.split()[-1] != "0":
                break
            time.sleep(1)
        assert hs.split() and hs.split()[-1] != "0", f"no WG handshake {hs}"
        print("PASS wireguard handshake relay<->mail")
        # sink + relay proxy
        sink_err = open(f"{td}/sink.err", "w")
        relay_err = open(f"{td}/relay.err", "w")
        procs.append(subprocess.Popen(
            ["sudo", "ip", "netns", "exec", "apex-mail", "python3",
             f"{td}/sink.py", f"{td}/received.txt"],
            stdout=sink_err, stderr=sink_err))
        procs.append(subprocess.Popen(
            ["sudo", "ip", "netns", "exec", "apex-relay", "python3",
             f"{td}/relay.py"], stdout=relay_err, stderr=relay_err))
        # wait until sink listens (probe from mail ns) and relay listens
        for ns, host, port in (("apex-mail", "10.99.0.2", 25),):
            for _ in range(30):
                r = run("sudo", "ip", "netns", "exec", ns, "python3", "-c",
                        f"import socket;socket.create_connection(('{host}',{port}),2).close()",
                        check=False)
                if r.returncode == 0:
                    break
                time.sleep(0.5)
            else:
                raise SystemExit(f"FATAL {ns} {host}:{port} never listens; "
                                 f"sink={open(f'{td}/sink.err').read()} "
                                 f"relay={open(f'{td}/relay.err').read()}")
        for _ in range(30):
            r = run("sudo", "ip", "netns", "exec", "apex-relay", "ss",
                    "-ltn", check=False)
            if ":2525" in r.stdout:
                break
            time.sleep(0.5)
        print("PASS sink+relay listening")
        sock = socket.create_connection(("172.31.0.2", 2525), timeout=10)
        sf = sock.makefile("rb")
        def dialogue(cmd=None):
            if cmd:
                sock.sendall(cmd)
            line = sf.readline()
            print("smtp<", line)
            if not line:
                print("sink.err:", open(f"{td}/sink.err").read())
                print("relay.err:", open(f"{td}/relay.err").read())
                raise SystemExit("FATAL smtp disconnected")
            return line
        assert dialogue().startswith(b"220")
        assert dialogue(b"EHLO client.example\r\n").startswith(b"250")
        assert dialogue(b"MAIL FROM:<sender@example.org>\r\n").startswith(b"250")
        assert dialogue(b"RCPT TO:<hallo@rout.be>\r\n").startswith(b"250")
        assert dialogue(b"DATA\r\n").startswith(b"354")
        sock.sendall(b"Subject: apex relay\r\n\r\nvia wireguard\r\n.\r\n")
        assert dialogue().startswith(b"250")
        sock.close()
        for _ in range(20):
            if os.path.exists(f"{td}/received.txt") and \
                    "via wireguard" in open(f"{td}/received.txt").read():
                break
            time.sleep(0.5)
        got = open(f"{td}/received.txt").read()
        assert "proxy_src=172.31.0.1" in got, got
        assert "via wireguard" in got, got
        print("PASS smtp via relay+wireguard, PROXYv2 client IP preserved")
        # tunnel down -> 421 hold, no fallback
        run("sudo", "ip", "netns", "exec", "apex-relay", "ip", "link",
            "set", "wg0", "down")
        sock = socket.create_connection(("172.31.0.2", 2525), timeout=10)
        banner = sock.recv(200).decode(); sock.close()
        assert banner.startswith("421"), banner
        print("PASS tunnel-down 421 queue-hold, no provider fallback")
    finally:
        for p in procs:
            p.kill()
        for ns in ("apex-relay", "apex-mail"):
            run("sudo", "ip", "netns", "del", ns, check=False)
        run("sudo", "ip", "link", "del", "apex-veth0", check=False)

if __name__ == "__main__":
    main()
