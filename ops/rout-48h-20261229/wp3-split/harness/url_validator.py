"""Reference SSRF URL/IP validator (playbook only, NOT production). ROUT / Delplanche.
Fail-closed: https only (http only if explicitly allowed), no credentials,
no non-standard ports, hostname must resolve (via injected resolver) to
ONLY globally-routable addresses; every resolved IP is checked (rebinding:
a second resolution returning a private IP is rejected by revalidate()).
IP literals incl. IPv4-mapped/6to4/teredo embeddings are unwrapped+checked.
Decimal/octal/hex IPv4 encodings are rejected outright (parser differentials).
"""
import ipaddress, re
from urllib.parse import urlparse

class Reject(ValueError): pass

BLOCKED_NETS=[ipaddress.ip_network(n) for n in [
 "0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16",
 "172.16.0.0/12","192.0.0.0/24","192.0.2.0/24","192.88.99.0/24","192.168.0.0/16",
 "198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/4","240.0.0.0/4",
 "255.255.255.255/32","::1/128","::/128","64:ff9b::/96","64:ff9b:1::/48",
 "100::/64","2001::/32","2001:2::/48","2001:db8::/32","2001:10::/28",
 "2002::/16","fc00::/7","fe80::/10","ff00::/8"]]
ALLOWED_PORTS={443}
HOST_RE=re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]{2,63}$")

def _unwrap(ip):
    if isinstance(ip,ipaddress.IPv6Address):
        if ip.ipv4_mapped: return ip.ipv4_mapped
        if ip.sixtofour: return ip.sixtofour
        if ip.teredo: return ip.teredo[1]
    return ip

def ip_allowed(ip_str):
    try: ip=ipaddress.ip_address(ip_str.strip())
    except ValueError: raise Reject(f"unparseable IP: {ip_str!r}")
    ip=_unwrap(ip)
    if not ip.is_global: return False
    return not any(ip in n for n in BLOCKED_NETS if ip.version==n.version)

def _looks_like_encoded_ipv4(host):
    # 2130706433, 0x7f000001, 0177.0.0.1, 127.1
    if re.fullmatch(r"\d+",host) or re.fullmatch(r"0x[0-9a-fA-F]+",host): return True
    parts=host.split(".")
    if all(re.fullmatch(r"(0x[0-9a-fA-F]+|\d+)",p) for p in parts) and len(parts)!=4: return True
    if len(parts)==4 and any(len(p)>1 and p.startswith("0") for p in parts): return True
    return False

def validate_url(url, resolver, allow_http=False):
    """resolver(host)->list[str IPs]. Returns (host, [validated IPs]).
    Caller MUST connect to a validated IP (pinning) with Host/SNI=host,
    and MUST re-run validate_url on every redirect hop."""
    if not isinstance(url,str) or len(url)>2048 or any(ord(c)<0x21 or ord(c)==0x7f for c in url):
        raise Reject("malformed URL")
    u=urlparse(url)
    schemes={"https"}|({"http"} if allow_http else set())
    if u.scheme not in schemes: raise Reject(f"scheme {u.scheme!r} not allowed")
    if u.username or u.password: raise Reject("credentials in URL")
    host=(u.hostname or "").lower().rstrip(".")
    if not host: raise Reject("no host")
    try: port=u.port
    except ValueError: raise Reject("bad port")
    if port is not None and port not in ALLOWED_PORTS|({80} if allow_http else set()):
        raise Reject(f"port {port} not allowed")
    if host in ("localhost",) or host.endswith((".local",".internal",".localhost",".home",".lan",".corp")):
        raise Reject("internal hostname")
    # IP literal?
    try:
        ip=ipaddress.ip_address(host)
        if not ip_allowed(host): raise Reject(f"IP literal not global: {host}")
        return host,[str(_unwrap(ip))]
    except ValueError as e:
        if "not global" in str(e): raise
    if _looks_like_encoded_ipv4(host): raise Reject("encoded IPv4 literal")
    if not HOST_RE.match(host): raise Reject("bad hostname")
    ips=resolver(host)
    if not ips: raise Reject("DNS returned nothing (fail-closed)")
    for ip in ips:
        if not ip_allowed(ip): raise Reject(f"DNS answer not global: {host} -> {ip}")
    return host,list(ips)

def revalidate(url, resolver, previous_ips, allow_http=False):
    """Anti-rebinding: re-resolve before connect/redirect; any new private
    answer rejects even if the first resolution was clean."""
    host,ips=validate_url(url,resolver,allow_http)
    return host,ips
