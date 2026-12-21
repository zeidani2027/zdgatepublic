"""Compatibility helpers: server-certificate pinning and alternative connection variants.

Newer Xray versions removed `allowInsecure`; links that ask for it are served by pinning the
certificate the server really presents (trust on first use).  When a server does not answer, the
app can try variants (TLS fragmenting, other browser fingerprints, other ALPN, mux) and remember the
one that works.
"""
import copy
import hashlib
import socket
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor

_pins = {}
_lock = threading.Lock()
TCP_NETS = ("tcp", "ws", "grpc", "http", "httpupgrade", "xhttp", "kcp")


def _node(ob):
    st = ob.get("settings", {})
    node = (st.get("vnext") or st.get("servers") or [None])[0]
    return (node or st).get("address", ""), int((node or st).get("port", 0) or 0)


def fetch_pin(host, port, sni, timeout=4.0):
    """SHA-256 (hex) of the leaf certificate a TLS server presents, or None."""
    key = (host, port, sni)
    with _lock:
        if key in _pins:
            return _pins[key]
    pin = None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=sni or None) as t:
                pin = hashlib.sha256(t.getpeercert(True)).hexdigest()
    except Exception:                                                   # noqa: BLE001
        pin = None
    if pin:
        with _lock:
            _pins[key] = pin
    return pin


def pin_dns(ob):
    """Replace the host name by a trusted IP (cached DoH fallback); keeps SNI / Host headers intact."""
    import tun
    try:
        return tun.pin_outbound(ob)[0]
    except Exception:                                                   # noqa: BLE001
        return ob


def needs_ip_pin(ob):
    """Xray 26.10+ refuses VLESS without TLS / encryption to a public IP address (domains are accepted)."""
    import ipaddress
    if not ob or ob.get("protocol") != "vless" or ob.get("_pin"):
        return False
    if (ob.get("streamSettings") or {}).get("security", "none") != "none":
        return False
    try:
        node = ob["settings"]["vnext"][0]
        if (node["users"][0].get("encryption") or "none") != "none":
            return False
        ip = ipaddress.ip_address(node["address"])
    except (KeyError, IndexError, ValueError, TypeError):
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local)


def pin_ip(ob):
    ob = copy.deepcopy(ob)
    node = ob["settings"]["vnext"][0]
    ip = node["address"]
    ob["_pin"] = "%s:%s" % (ip, node["port"])
    node["address"] = "zg-%s.zgate.invalid" % ip.replace(".", "-").replace(":", "-")
    return ob


def prepare(ob, dns=False):
    """Copy of `ob` that the current Xray accepts: "insecure" links get a pinned certificate."""
    if dns:
        ob = pin_dns(ob)
    if needs_ip_pin(ob):                     # after the DNS pin: that one turns host names into IPs
        ob = pin_ip(ob)
    ss = ob.get("streamSettings") or {}
    if not ss.get("_insecure"):
        return ob
    ob = copy.deepcopy(ob)
    ss = ob["streamSettings"]
    ss.pop("_insecure", None)
    tls = ss.get("tlsSettings")
    if tls is None or tls.get("pinnedPeerCertSha256") or ss.get("network") not in TCP_NETS:
        return ob                                   # QUIC based (hysteria): no way to fetch a pin here
    host, port = _node(ob)
    pin = fetch_pin(host, port, tls.get("serverName") or host) if host and port else None
    if pin:
        tls["pinnedPeerCertSha256"] = pin
    return ob


def prepare_many(obs, workers=24, dns=False):
    if not dns and not any((o or {}).get("streamSettings", {}).get("_insecure") or needs_ip_pin(o) for o in obs):
        return list(obs)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(lambda o: prepare(o, dns) if o else o, obs))


def _addr(ob):
    try:
        st = ob.get("settings", {})
        if st.get("vnext"):
            return st["vnext"][0]["address"]
        if st.get("servers"):
            return st["servers"][0]["address"]
    except (KeyError, IndexError, TypeError):
        pass
    return None


def variants(ob):
    """Alternative ways to reach the same server: [(name, outbound)] most promising first."""
    out = []
    if ob.get("_sb"):
        return out
    ss = ob.get("streamSettings") or {}
    sec, net = ss.get("security"), ss.get("network")
    proto = ob.get("protocol")
    if sec in ("tls", "reality") and net != "hysteria":
        out.append(("frag", dict(ob, _frag=True)))
        key = "tlsSettings" if sec == "tls" else "realitySettings"
        cur = (ss.get(key) or {}).get("fingerprint", "")
        for fp in ("chrome", "firefox", "randomized", "ios"):
            if fp != cur:
                o = copy.deepcopy(ob)
                o["streamSettings"][key]["fingerprint"] = fp
                out.append(("fp-" + fp, o))
        o = copy.deepcopy(ob)
        o["streamSettings"][key]["fingerprint"] = "chrome"
        o["_frag"] = True
        out.append(("frag+chrome", o))
    if sec == "tls":
        cur = (ss.get("tlsSettings") or {}).get("alpn") or []
        for name, alpn in (("alpn-h1", ["http/1.1"]), ("alpn-h2", ["h2", "http/1.1"])):
            if alpn != cur:
                o = copy.deepcopy(ob)
                o["streamSettings"]["tlsSettings"]["alpn"] = alpn
                out.append((name, o))
    if sec == "tls":
        tl = ss.get("tlsSettings") or {}
        host = _addr(ob)
        if host and tl.get("serverName") != host:
            o = copy.deepcopy(ob)
            o["streamSettings"]["tlsSettings"]["serverName"] = host
            out.append(("sni-host", o))
    if net == "xhttp":
        xs = ss.get("xhttpSettings") or {}
        for mode in ("auto", "packet-up", "stream-up", "stream-one"):
            if xs.get("mode", "auto") != mode:
                o = copy.deepcopy(ob)
                o["streamSettings"].setdefault("xhttpSettings", {})["mode"] = mode
                out.append(("xhttp-" + mode, o))
    flow = any(u.get("flow") for n in (ob.get("settings", {}).get("vnext") or []) for u in n.get("users", []))
    if proto in ("vless", "vmess", "trojan", "shadowsocks") and net in ("tcp", "ws", "httpupgrade") \
            and not flow and "mux" not in ob:
        out.append(("mux", dict(ob, mux={"enabled": True, "concurrency": 8, "xudpConcurrency": 16,
                                         "xudpProxyUDP443": "reject"})))
    return out


def by_name(ob, name):
    for n, o in variants(ob):
        if n == name:
            return o
    return ob
