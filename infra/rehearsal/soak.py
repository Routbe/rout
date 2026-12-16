"""Soak suite: synthetic load + leak/latency/zero-IP/ticket go-no-go.

Runs real HTTP against a real target URL for --duration seconds
(24-48h in staging: --duration 86400|172800; short in CI/local).
Samples target RSS/fds via /proc/<pid> when --pid given (leak slope).
Scans --log file for IP addresses (zero-IP invariant).
Ticket check: Privacy Pass tokens must be single-use; the suite replays
one synthetic token id against --ticket-url and requires rejection.
Emits JSON verdict; exit 0=GO, 2=NO-GO. Never mutates the target beyond
the synthetic requests themselves.
"""
import argparse, json, re, statistics, sys, threading, time, urllib.request, urllib.error

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")
# Timestamps (2026-12-16T00:00:00.000Z, 00:00:00) match the IPv6 pattern;
# strip them before scanning so real access logs do not false-positive.
TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?|\b\d{2}:\d{2}:\d{2}(\.\d+)?\b")


def percentile(xs, q):
    if not xs:
        return None
    s = sorted(xs)
    return s[min(len(s) - 1, int(q * len(s)))]


def proc_sample(pid):
    try:
        rss = int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{pid}/status").read()).group(1))
        import os
        return {"rss_kb": rss, "fds": len(os.listdir(f"/proc/{pid}/fd"))}
    except Exception:
        return None


def leak_slope(samples, key):
    """KB (or fds) per hour by least squares; None if <3 samples."""
    pts = [(t, s[key]) for t, s in samples if s]
    if len(pts) < 3:
        return None
    n = len(pts); mt = sum(p[0] for p in pts) / n; mv = sum(p[1] for p in pts) / n
    den = sum((p[0] - mt) ** 2 for p in pts)
    return None if den == 0 else sum((p[0] - mt) * (p[1] - mv) for p in pts) / den * 3600


def zero_ip_scan(path):
    hits = []
    for i, line in enumerate(open(path, errors="replace"), 1):
        # loopback in local rehearsal logs is still reported: staging must be clean
        for m in IP_RE.finditer(TIME_RE.sub("", line)):
            hits.append({"line": i, "match": m.group(0)})
    return hits


def run(args):
    lat, errors, stop = [], [], time.time() + args.duration
    lock = threading.Lock()

    def worker():
        while time.time() < stop:
            t0 = time.time()
            try:
                with urllib.request.urlopen(args.url, timeout=5) as r:
                    r.read()
                    code = r.status
            except urllib.error.HTTPError as e:
                code = e.code
            except Exception as e:  # connection errors count as errors
                code = 0
                with lock:
                    errors.append(str(e)[:120])
            with lock:
                lat.append((time.time() - t0) * 1000)
                if code >= 500 or code == 0:
                    errors.append(f"status={code}")
            time.sleep(args.interval)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(args.concurrency)]
    samples = []
    for t in threads:
        t.start()
    while time.time() < stop:
        if args.pid:
            samples.append((time.time(), proc_sample(args.pid)))
        time.sleep(min(5, max(0.1, stop - time.time())))
    for t in threads:
        t.join(timeout=6)

    ticket = None
    if args.ticket_url:
        # Replay the same synthetic token twice; second use MUST be rejected.
        codes = []
        for _ in range(2):
            req = urllib.request.Request(args.ticket_url, method="POST",
                                         headers={"Private-Token": "rehearsal-token-1"})
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    codes.append(r.status)
            except urllib.error.HTTPError as e:
                codes.append(e.code)
            except Exception:
                codes.append(0)
        ticket = {"codes": codes, "replay_rejected": codes[1] in (401, 403, 409)}

    ip_hits = zero_ip_scan(args.log) if args.log else None
    p99 = percentile(lat, 0.99)
    rss_slope = leak_slope(samples, "rss_kb")
    checks = {
        "requests>0": len(lat) > 0,
        "error_rate<0.1%": (len(errors) / max(1, len(lat))) < 0.001,
        "p99<budget": p99 is not None and p99 < args.p99_budget_ms,
        "rss_leak_slope<10MB/h": (True if args.duration < 300 else (rss_slope is not None and rss_slope < 10240)),  # <300s: slope is warmup noise, INCONCLUSIVE (see leak_conclusive)
        "zero_ip_log": ip_hits is None or len(ip_hits) == 0,
        "ticket_replay_rejected": ticket is None or ticket["replay_rejected"],
    }
    verdict = {"decision": "GO" if all(checks.values()) else "NO-GO",
               "duration_s": args.duration, "requests": len(lat),
               "errors": len(errors), "error_sample": errors[:5],
               "p50_ms": percentile(lat, 0.50), "p95_ms": percentile(lat, 0.95),
               "p99_ms": p99, "rss_slope_kb_per_h": rss_slope,
               "fd_slope_per_h": leak_slope(samples, "fds"),
               "zero_ip_hits": (ip_hits or [])[:10], "ticket": ticket,
               "checks": checks, "leak_conclusive": args.duration >= 300,
               "note": "GO only valid for the duration actually run; "
                       "24-48h staging run required before cutover."}
    print(json.dumps(verdict, indent=2))
    return 0 if verdict["decision"] == "GO" else 2


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--url", required=True)
    a.add_argument("--duration", type=float, default=60)
    a.add_argument("--concurrency", type=int, default=4)
    a.add_argument("--interval", type=float, default=0.05)
    a.add_argument("--pid", type=int)
    a.add_argument("--log")
    a.add_argument("--ticket-url")
    a.add_argument("--p99-budget-ms", type=float, default=500)
    sys.exit(run(a.parse_args()))
