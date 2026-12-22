"""Fast, poison-resistant name resolution for server host names.

The system resolver is tried first.  Answers that look injected (private / loopback addresses, the ISP block-page
range) or failures fall back to channels that do not depend on it, all started together, first good answer wins:

  tier 1  the VPN itself (when connected), DNS-over-HTTPS to several providers (by IP, with the provider's own name or
          a harmless name in the TLS handshake), and the old JSON DoH requests
  tier 2  plain DNS over TCP and UDP to public resolvers (an ISP often poisons UDP but lets TCP pass)

Results are cached so connecting and testing do not wait for DNS again.
"""
import base64
import concurrent.futures
import http.client
import ipaddress
import json
import random
import socket
import ssl
import struct
import threading
import time
import urllib.parse
import urllib.request

# DoH over the plain JSON API (system proxy settings apply: with the VPN on, these go through it)
DOH = ("https://1.1.1.1/dns-query?name=%s&type=A", "https://8.8.8.8/resolve?name=%s&type=A",
       "https://dns.google/resolve?name=%s&type=A")
# DoH (RFC 8484, binary): (address, name in the TLS handshake, Host header)
DOH_ENDPOINTS = (
    ("1.1.1.1", "cloudflare-dns.com", "cloudflare-dns.com"),
    ("1.0.0.1", "cloudflare-dns.com", "cloudflare-dns.com"),
    ("8.8.8.8", "dns.google", "dns.google"),
    ("8.8.4.4", "dns.google", "dns.google"),
    ("9.9.9.9", "dns.quad9.net", "dns.quad9.net"),
    ("94.140.14.14", "dns.adguard-dns.com", "dns.adguard-dns.com"),
)
UDP_SERVERS = ("8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222")
TCP_SERVERS = ("8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222")
DNS_PORT = 53
DOH_PORT = 443
PROXY_PORT = None                    # the VPN's local SOCKS port while connected (set by the backend)
_cache = {}
_lock = threading.Lock()
TTL_GOOD, TTL_BAD = 600, 30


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


# ---------------------------------------------------------------- DNS wire format
def _wire_query(host):
    qid = random.randrange(65536)
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for part in host.rstrip(".").split("."):
        b = part.encode("idna")
        q += bytes([len(b)]) + b
    return qid, q + b"\x00" + struct.pack("!HH", 1, 1)


def _skip_name(data, i):
    while i < len(data):
        n = data[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += 1 + n
    return len(data)


def _wire_parse(data, qid):
    """The IPv4 addresses of an answer ([] when it is not the answer to this query, or has no address)."""
    if len(data) < 12:
        return []
    rid, flags, qd, an = struct.unpack("!HHHH", data[:8])
    if rid != qid or flags & 0xF:
        return []
    i = 12
    for _ in range(qd):
        i = _skip_name(data, i) + 4
    out = []
    for _ in range(an):
        i = _skip_name(data, i)
        if i + 10 > len(data):
            break
        typ, _cls, _ttl, ln = struct.unpack("!HHIH", data[i:i + 10])
        i += 10
        if typ == 1 and ln == 4:
            out.append(".".join(str(x) for x in data[i:i + 4]))
        i += ln
    return out


def _clean(ips):
    return sorted({i for i in ips if not bogus(i)})


# ---------------------------------------------------------------- channels
def _udp(server, host, timeout):
    qid, q = _wire_query(host)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, (server, DNS_PORT))
        end = time.time() + timeout
        while time.time() < end:
            data, _a = s.recvfrom(2048)
            ips = _wire_parse(data, qid)
            if ips:
                return _clean(ips)
        return []
    finally:
        s.close()


def _tcp_exchange(s, q, qid):
    s.sendall(struct.pack("!H", len(q)) + q)
    head = b""
    while len(head) < 2:
        c = s.recv(2 - len(head))
        if not c:
            return []
        head += c
    need, body = struct.unpack("!H", head)[0], b""
    while len(body) < need:
        c = s.recv(need - len(body))
        if not c:
            break
        body += c
    return _clean(_wire_parse(body, qid))


def _tcp(server, host, timeout):
    qid, q = _wire_query(host)
    with socket.create_connection((server, DNS_PORT), timeout=timeout) as s:
        s.settimeout(timeout)
        return _tcp_exchange(s, q, qid)


def _via_vpn(host, timeout, dns_ip="1.1.1.1"):
    """DNS over TCP to a public resolver, through the VPN's local SOCKS port."""
    port = PROXY_PORT
    if not port:
        raise OSError("the VPN is not connected")
    qid, q = _wire_query(host)
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            raise OSError("SOCKS refused")
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dns_ip) + struct.pack("!H", DNS_PORT))
        r = s.recv(10)
        if len(r) < 2 or r[1] != 0:
            raise OSError("SOCKS connect failed")
        return _tcp_exchange(s, q, qid)


def _doh(ip, sni, hostname, host, timeout):
    """DoH (binary form) to `ip`: the TLS handshake carries `sni`, the request is for `hostname`."""
    try:
        return _doh_once(ip, sni, hostname, host, timeout, True)
    except ssl.SSLCertVerificationError:
        # Windows loads root certificates on demand, so one may be missing on this PC.  Plain DNS is just as
        # unauthenticated: take the answer anyway (injected addresses are filtered out below).
        return _doh_once(ip, sni, hostname, host, timeout, False)


def _doh_once(ip, sni, hostname, host, timeout, verify):
    qid, q = _wire_query(host)
    path = "/dns-query?dns=" + base64.urlsafe_b64encode(q).rstrip(b"=").decode()
    ctx = ssl.create_default_context()
    ctx.check_hostname = verify and sni == hostname
    if not verify:
        ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((ip, DOH_PORT), timeout=timeout)
    try:
        conn = http.client.HTTPConnection(ip, DOH_PORT, timeout=timeout)
        conn.sock = ctx.wrap_socket(raw, server_hostname=sni)
        conn.request("GET", path, headers={"Host": hostname, "Accept": "application/dns-message"})
        resp = conn.getresponse()
        body = resp.read()
        if resp.status != 200:
            raise OSError("HTTP %d" % resp.status)
        return _clean(_wire_parse(body, qid))
    finally:
        try:
            raw.close()
        except OSError:
            pass


def _doh_json(tpl, host, timeout):
    req = urllib.request.Request(tpl % urllib.parse.quote(host), headers={"Accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read().decode("utf-8", "replace"))
    return _clean(a["data"] for a in data.get("Answer", []) if a.get("type") == 1)


def _tier1(host, timeout):
    m = []
    if PROXY_PORT:
        m.append(("vpn tcp 1.1.1.1", lambda: _via_vpn(host, timeout)))
    for ip, sni, hn in DOH_ENDPOINTS:
        m.append(("doh %s (%s%s)" % (ip, sni, "" if sni == hn else " -> " + hn), lambda a=(ip, sni, hn): _doh(*a, host, timeout)))
    for tpl in DOH:
        m.append(("doh-json " + urllib.parse.urlparse(tpl).netloc, lambda t=tpl: _doh_json(t, host, timeout)))
    return m


def _tier2(host, timeout):
    m = [("tcp53 " + s, lambda s=s: _tcp(s, host, timeout)) for s in TCP_SERVERS]
    m += [("udp53 " + s, lambda s=s: _udp(s, host, timeout)) for s in UDP_SERVERS]
    return m


def _race(methods, wait):
    """Run every channel at once; the first usable answer wins.  -> (ips, channel name)."""
    if not methods:
        return [], ""
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=len(methods))
    try:
        futs = {ex.submit(fn): name for name, fn in methods}
        try:
            for f in concurrent.futures.as_completed(futs, timeout=wait):
                try:
                    ips = f.result()
                except Exception:                                       # noqa: BLE001
                    continue
                if ips:
                    return ips, futs[f]
        except concurrent.futures.TimeoutError:
            pass
        return [], ""
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


def fallback_resolve(host, timeout=3.0):
    """Names the system DNS cannot give: (ips, channel) from the independent channels, tier 1 first."""
    for tier, wait in ((_tier1, timeout + 1.0), (_tier2, timeout)):
        ips, via = _race(tier(host, timeout), wait)
        if ips:
            return ips, via
    return [], ""


def doh_resolve(host, timeout=3.0):
    """Secure channels only (VPN / DNS-over-HTTPS)."""
    return _race(_tier1(host, timeout), timeout + 1.0)[0]


def probe_methods(host, timeout=4.0):
    """Every channel on its own, for the report: [(name, ips or None, ms, error)]."""
    methods = _tier1(host, timeout) + _tier2(host, timeout)
    out = [None] * len(methods)

    def run(i):
        t = time.time()
        try:
            ips = methods[i][1]()
            out[i] = (methods[i][0], ips or None, int((time.time() - t) * 1000), "" if ips else "no usable answer")
        except Exception as e:                                          # noqa: BLE001
            out[i] = (methods[i][0], None, int((time.time() - t) * 1000), "%s: %s" % (type(e).__name__, str(e)[:80]))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(methods))) as ex:
        list(ex.map(run, range(len(methods))))
    return out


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
        good = fallback_resolve(host)[0]
        if not good:
            good, ttl = sysips if sysips and host in ("localhost",) else [], TTL_BAD
    with _lock:                                                   # a failure is remembered briefly too: many servers
        _cache[host] = (good, now + ttl)                          # share a name, and each would wait for the same timeouts
    return good
