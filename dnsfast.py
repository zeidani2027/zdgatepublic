"""Fast, poison-resistant name resolution for server host names.

The system resolver is tried first; answers that look injected (private / loopback addresses) or
failures fall back to DNS-over-HTTPS.  Results are cached so connecting and testing do not wait for
DNS again.
"""
import ipaddress
import json
import socket
import threading
import time
import urllib.parse
import urllib.request

DOH = ("https://1.1.1.1/dns-query?name=%s&type=A", "https://8.8.8.8/resolve?name=%s&type=A",
       "https://dns.google/resolve?name=%s&type=A")
_cache = {}
_lock = threading.Lock()
TTL_GOOD, TTL_BAD = 600, 45


def bogus(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return a.is_private or a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast \
        or a.is_reserved or ip.startswith("10.10.34.")


def system_resolve(host):
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(host, None, socket.AF_INET)})
    except OSError:
        return []


def doh_resolve(host, timeout=3.0):
    q = urllib.parse.quote(host)
    for tpl in DOH:
        try:
            req = urllib.request.Request(tpl % q, headers={"Accept": "application/dns-json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.loads(r.read().decode("utf-8", "replace"))
            ips = [a["data"] for a in data.get("Answer", []) if a.get("type") == 1]
            ips = [i for i in ips if not bogus(i)]
            if ips:
                return sorted(set(ips))
        except Exception:                                               # noqa: BLE001
            continue
    return []


def resolve(host, use_cache=True):
    """IPv4 addresses for `host` (an IP literal is returned as is)."""
    try:
        socket.inet_aton(host)
        return [host]
    except OSError:
        pass
    now = time.time()
    if use_cache:
        with _lock:
            hit = _cache.get(host)
            if hit and hit[1] > now:
                return hit[0]
    sysips = system_resolve(host)
    good = [i for i in sysips if not bogus(i)]
    ttl = TTL_GOOD
    if not good:
        good = doh_resolve(host)
        if not good:
            good, ttl = sysips if sysips and host in ("localhost",) else [], TTL_BAD
    if good:
        with _lock:
            _cache[host] = (good, now + ttl)
    return good
