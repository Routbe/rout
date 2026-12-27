#!/usr/bin/env python3
"""Populate the nftables neon_pg4/neon_pg6 sets from DATABASE_URL.

The forward chain pins container tcp/5432 egress to these sets (plus
the future EU-PostgreSQL private subnet): a generic br-* 5432 accept
would be an exfiltration channel to any PostgreSQL-shaped listener.
The sets ship empty in nftables-single.nft, so this resolver is the
only thing that opens Neon egress, and it must run before the app
(rout-neon-pg.service is Before=rout-single.service) and after every
bundle install (install_bundle replaces the whole table, wiping the
sets; rout-pull activate() restarts this unit before rout-single).

Contract:
- Endpoint hostnames come only from DATABASE_URL in the tmpfs runtime
  envs (rout + rout-admin, union). Credentials are parsed in memory,
  never logged, never written to state. Log lines carry counts only.
- Hostname must be a *.neon.tech endpoint on port 5432 (the nft rule
  is 5432-only; a different port is a config error, fail loud).
- Every resolved address must be a global unicast IP. A private,
  loopback, link-local or documentation address in the answer means
  DNS rebinding or a poisoned resolver: refuse the whole answer.
- The set replace is ONE nft transaction (flush + add for both
  families in a single `nft -f -` invocation, pre-checked with
  `nft -c`): packets see the old set or the new set, never a
  half-populated one, and a failed apply changes nothing.
- DNS failure (NXDOMAIN, timeout, empty answer, refused answer)
  never flushes: the last-good addresses from state are re-applied
  (covers reboot, where nftables.service loads empty sets) and the
  run exits 0 degraded; the 2-minute timer retries. With no
  last-good state the sets stay empty (fail-closed) and the run
  exits 1 so OnFailure alerts and a generation activate aborts into
  rollback instead of restarting the app without DB egress.
- Rotation grace: addresses seen within ROUT_NEON_PG_GRACE_SEC
  (default 600s) for the same endpoint host set stay in the set, so
  a container resolving a just-rotated-out pooler address still
  connects while DNS converges. Established connections never depend
  on the set (ct established accept precedes it).
"""
import ipaddress
import json
import os
import pathlib
import socket
import subprocess
import sys
import time
import urllib.parse

RUNTIME_ENVS = os.environ.get(
    "ROUT_NEON_PG_RUNTIME_ENVS",
    "/run/rout-app/runtime.env:/run/rout-admin/runtime.env").split(":")
STATE_FILE = pathlib.Path(os.environ.get(
    "ROUT_NEON_PG_STATE", "/var/lib/rout/neon-pg/last-good.json"))
NFT_BIN = os.environ.get("ROUT_NEON_PG_NFT_BIN", "/usr/sbin/nft")
TABLE = os.environ.get("ROUT_NEON_PG_TABLE", "inet rout_single")
GRACE_SEC = int(os.environ.get("ROUT_NEON_PG_GRACE_SEC", "600"))
MAX_PER_FAMILY = 32


class ConfigError(Exception):
    """DATABASE_URL shape is wrong; applying last-good would mask it."""


class ResolutionError(Exception):
    """Transient DNS problem; last-good is the correct fallback."""


def parse_database_url(value):
    url = urllib.parse.urlsplit(value)
    if url.scheme not in ("postgres", "postgresql"):
        raise ConfigError("scheme")
    host = (url.hostname or "").lower()
    if not host.endswith(".neon.tech"):
        raise ConfigError("host_suffix")
    try:
        port = url.port or 5432
    except ValueError:
        raise ConfigError("port")
    if port != 5432:
        raise ConfigError("port_not_5432")
    return host


def read_endpoint_hosts(paths):
    hosts = []
    for path in paths:
        try:
            lines = pathlib.Path(path).read_text().splitlines()
        except OSError:
            raise ConfigError("runtime_env_unreadable")
        found = None
        for line in lines:
            if line.startswith("DATABASE_URL="):
                raw = line[len("DATABASE_URL="):].strip()
                if len(raw) >= 2 and raw[0] == "'" and raw[-1] == "'":
                    raw = raw[1:-1].replace("'\\''", "'")
                found = raw
        if not found:
            raise ConfigError("database_url_missing")
        host = parse_database_url(found)
        if host not in hosts:
            hosts.append(host)
    if not hosts:
        raise ConfigError("no_endpoint")
    return sorted(hosts)


def resolve_hosts(hosts, getaddrinfo=socket.getaddrinfo):
    v4, v6 = set(), set()
    for host in hosts:
        try:
            infos = getaddrinfo(host, 5432, socket.AF_UNSPEC,
                                socket.SOCK_STREAM)
        except OSError:
            raise ResolutionError("dns_failed")
        if not infos:
            raise ResolutionError("dns_empty")
        for family, _type, _proto, _canon, sockaddr in infos:
            try:
                ip = ipaddress.ip_address(sockaddr[0])
            except ValueError:
                raise ResolutionError("dns_bad_address")
            if not ip.is_global:
                raise ResolutionError("dns_non_global_address")
            (v4 if family == socket.AF_INET else v6).add(str(ip))
    if not v4 and not v6:
        raise ResolutionError("dns_empty")
    if len(v4) > MAX_PER_FAMILY or len(v6) > MAX_PER_FAMILY:
        raise ResolutionError("dns_too_many_addresses")
    return v4, v6


def load_state():
    try:
        state = json.loads(STATE_FILE.read_text())
        if state.get("schema") != 1:
            return None
        return state
    except (OSError, ValueError):
        return None


def save_state(hosts, v4_seen, v6_seen, now):
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    payload = json.dumps({"schema": 1, "updated_at": now, "hosts": hosts,
                          "v4": v4_seen, "v6": v6_seen},
                         sort_keys=True) + "\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, STATE_FILE)


def transaction(v4, v6):
    lines = [f"flush set {TABLE} neon_pg4",
             f"flush set {TABLE} neon_pg6"]
    if v4:
        lines.append(f"add element {TABLE} neon_pg4 "
                     "{ " + ", ".join(sorted(v4)) + " }")
    if v6:
        lines.append(f"add element {TABLE} neon_pg6 "
                     "{ " + ", ".join(sorted(v6)) + " }")
    return ("\n".join(lines) + "\n").encode()


def apply_sets(v4, v6, run=subprocess.run):
    data = transaction(v4, v6)
    for argv in ([NFT_BIN, "-c", "-f", "-"], [NFT_BIN, "-f", "-"]):
        result = run(argv, input=data, capture_output=True, timeout=15)
        if result.returncode != 0:
            raise RuntimeError("nft_apply_failed")


def main(now=None, getaddrinfo=socket.getaddrinfo, run=subprocess.run):
    now = int(time.time()) if now is None else now
    try:
        hosts = read_endpoint_hosts(RUNTIME_ENVS)
    except ConfigError as e:
        print(f"ROUT_NEON_PG fail reason=config_{e}", flush=True)
        return 1
    state = load_state()
    same_hosts = bool(state) and state.get("hosts") == hosts
    try:
        v4, v6 = resolve_hosts(hosts, getaddrinfo)
    except ResolutionError as e:
        if not same_hosts:
            print(f"ROUT_NEON_PG fail reason={e}_no_last_good",
                  flush=True)
            return 1
        v4 = set(state.get("v4", {}))
        v6 = set(state.get("v6", {}))
        if not v4 and not v6:
            print(f"ROUT_NEON_PG fail reason={e}_empty_last_good",
                  flush=True)
            return 1
        try:
            apply_sets(v4, v6, run)
        except Exception:
            print("ROUT_NEON_PG fail reason=nft_apply_failed",
                  flush=True)
            return 1
        print(f"ROUT_NEON_PG ok source=last_good reason={e} "
              f"v4={len(v4)} v6={len(v6)}", flush=True)
        return 0
    # Rotation grace for the same endpoint set only: a DATABASE_URL
    # host change must not keep the old project's addresses alive.
    v4_seen = {ip: now for ip in v4}
    v6_seen = {ip: now for ip in v6}
    if same_hosts:
        for seen, fresh in ((state.get("v4", {}), v4_seen),
                            (state.get("v6", {}), v6_seen)):
            for ip, last_seen in seen.items():
                if ip not in fresh and now - int(last_seen) <= GRACE_SEC:
                    fresh[ip] = int(last_seen)
    try:
        apply_sets(set(v4_seen), set(v6_seen), run)
    except Exception:
        print("ROUT_NEON_PG fail reason=nft_apply_failed", flush=True)
        return 1
    save_state(hosts, v4_seen, v6_seen, now)
    print(f"ROUT_NEON_PG ok source=dns v4={len(v4_seen)} "
          f"v6={len(v6_seen)}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
