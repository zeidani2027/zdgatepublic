"""Ways to bring a server back: more variants, other addresses, and reaching it THROUGH a working server."""
import copy, os, socket, struct, sys, tempfile, threading
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import backend, compat, connreport, dnsfast, engine, tun
from backend import Backend

U = "11111111-2222-3333-4444-555555555555"
def vl(host, port, sec="tls", net="ws", fp="chrome"):
    ss = {"network": net, "security": sec}
    if sec == "tls": ss["tlsSettings"] = {"serverName": host, "fingerprint": fp, "alpn": ["h2"]}
    if sec == "reality": ss["realitySettings"] = {"serverName": "play.google.com", "fingerprint": fp, "publicKey": "k", "shortId": "s"}
    if net == "ws": ss["wsSettings"] = {"path": "/x", "headers": {"Host": host}}
    return {"protocol": "vless", "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": U, "encryption": "none"}]}]}, "streamSettings": ss}

# ---- variants: usual first, the long tail on request
tl = vl("h.example", 443)
base = [n for n, _ in compat.variants(tl)]
ext = [n for n, _ in compat.variants(tl, True)]
assert ext[:len(base)] == base and len(ext) > len(base) + 15, (len(base), len(ext))
for need in ("fp-android", "fp-edge", "fp-safari", "fp-qq", "frag-small", "frag-big+chrome", "tls12", "fp-go"):
    assert need in ext, need
assert "tls12" not in [n for n, _ in compat.variants(vl("1.2.3.4", 1198, "reality", "tcp"), True)], "Reality needs TLS 1.3"
o = dict(compat.variants(tl, True))["tls12"]; assert o["streamSettings"]["tlsSettings"]["maxVersion"] == "1.2" and "maxVersion" not in tl["streamSettings"]["tlsSettings"]
o = dict(compat.variants(tl, True))["fp-go"]; assert "fingerprint" not in o["streamSettings"]["tlsSettings"]
assert compat.by_name(tl, "fp-android")["streamSettings"]["tlsSettings"]["fingerprint"] == "android", "a remembered long-tail name resolves"
assert compat.by_name(tl, "ip3")["_ip_index"] == 2 and compat.by_name(tl, "nope") is tl
assert [n for n, _ in compat.ip_variants(tl, 3)] == ["ip2", "ip3"] and compat.ip_variants(tl, 1) == []

# ---- expand: fragment profile, chaining through another server
fr = engine.expand(dict(tl, _frag=dict(compat.FRAG_PROFILES["frag-small"])), "t")
assert fr[1]["settings"]["fragment"]["length"] == "10-30"
assert engine.expand(dict(tl, _frag=True), "t")[1]["settings"]["fragment"] == engine.FRAGMENT
W = vl("w.example", 8443)
ch = engine.expand(compat.via_variant(tl, W), "t")
assert [o["tag"] for o in ch] == ["t", "via-t"] and ch[0]["streamSettings"]["sockopt"]["dialerProxy"] == "via-t"
assert "sockopt" not in ch[1].get("streamSettings", {}) and ch[1]["settings"]["vnext"][0]["address"] == "w.example"
pinned = dict(vl("5.6.7.8", 80, "none", "tcp"), _pin="5.6.7.8:80")
ch = engine.expand(compat.via_variant(pinned, W), "p")
assert [o["tag"] for o in ch] == ["p", "pin-p", "via-p"], [o["tag"] for o in ch]
assert ch[0]["streamSettings"]["sockopt"]["dialerProxy"] == "pin-p" and ch[1]["streamSettings"]["sockopt"]["dialerProxy"] == "via-p"
ch = engine.expand(dict(compat.via_variant(tl, W), _frag=True), "f")
assert ch[1]["tag"] == "frag-f" and ch[1]["streamSettings"]["sockopt"]["dialerProxy"] == "via-f"
assert "_via" not in ch[0] and "_ip_index" not in engine.expand(compat.by_name(tl, "ip2"), "x")[0]

# ---- another address of the same host name
tun.resolve = lambda host: ["93.184.216.1", "93.184.216.2", "93.184.216.3"]
assert tun.pin_outbound(tl)[0]["settings"]["vnext"][0]["address"] == "93.184.216.1"
assert tun.pin_outbound(compat.by_name(tl, "ip2"))[0]["settings"]["vnext"][0]["address"] == "93.184.216.2"
assert tun.pin_outbound(compat.by_name(tl, "ip3"))[0]["settings"]["vnext"][0]["address"] == "93.184.216.3"
p = compat.prepare(compat.by_name(tl, "ip2"))                   # dns=False, but an alternative address is always pinned
assert p["settings"]["vnext"][0]["address"] == "93.184.216.2" and p["streamSettings"]["tlsSettings"]["serverName"] == "h.example"
assert p["streamSettings"]["wsSettings"]["headers"]["Host"] == "h.example"

# ---- backend: remembered "via:" names, tiered search, via search
L = lambda host, port, n: "vless://%s@%s:%d?security=tls&sni=%s&type=tcp#%s" % (U, host, port, host, n)
T, Wl, W2 = L("127.0.0.2", 1001, "target"), L("127.0.0.3", 1002, "w1"), L("127.0.0.4", 1003, "w2")
b = Backend(); b.cfg["compat"] = True; b.cfg["fast_dns"] = False; b.cfg["variants"] = {}
b.pings.update({T: -1, Wl: 300, W2: 900})
b.cfg["variants"][T] = compat.VIA + Wl
ob = b.ob_raw(T)
assert ob["_via"]["settings"]["vnext"][0]["address"] == "127.0.0.3" and ob["settings"]["vnext"][0]["address"] == "127.0.0.2"
b.cfg["variants"][T] = compat.VIA + "vless://gone"
assert "_via" not in b.ob_raw(T), "the helper server is gone: direct"
b.cfg["variants"][T] = "fp-android"
assert b.ob_raw(T)["streamSettings"]["tlsSettings"]["fingerprint"] == "android"
pins = []
orig_pin = tun.pin_outbound
tun.pin_outbound = lambda o: (pins.append(o), (copy.deepcopy(o), ["9.9.9.%d" % len(pins)]))[1]
v_ob, ips = b._pin(compat.via_variant(b.get_info(T)["outbound"], b.get_info(Wl)["outbound"]))
assert len(pins) == 2 and ips == ["9.9.9.1", "9.9.9.2"] and "_via" in v_ob, "the helper server's address is routed outside the tunnel too"
tun.pin_outbound = orig_pin

def fake_ping(winners):
    """ping_many stand-in: an outbound answers when winners(ob) says so."""
    def f(obs, cb, **k):
        for i, o in enumerate(obs):
            cb(i, 400 if o is not None and winners(o) else None)
    return f

b.cfg["variants"] = {}
backend.ping_many = fake_ping(lambda o: False)
assert b.compat_search([T]) == 0 and T not in b.cfg["variants"]
fp_of = lambda o: (o.get("streamSettings") or {}).get("tlsSettings", {}).get("fingerprint")
seen = []
def only_android(o): seen.append(1); return fp_of(o) == "android"
backend.ping_many = fake_ping(only_android)
assert b.compat_search([T]) == 1 and b.cfg["variants"][T] == "fp-android", b.cfg["variants"]
assert b.pings[T] == 400 and b.why[T] == "ok"
# the long tail is only used for servers the usual variants did not revive
b.cfg["variants"] = {}; ext_seen = []
def usual_works(o): ext_seen.append(fp_of(o)); return fp_of(o) == "firefox"
backend.ping_many = fake_ping(usual_works)
assert b.compat_search([T]) == 1 and b.cfg["variants"][T] == "fp-firefox" and "android" not in ext_seen

b.cfg["variants"] = {}; b.pings[T] = -1
backend.ping_many = fake_ping(lambda o: "_via" in o)
assert b.via_search([T]) == 1 and b.cfg["variants"][T] == compat.VIA + Wl, "the best working server carries it"
b.cfg["compat"] = False; b.cfg["variants"] = {}
assert b.via_search([T]) == 0, "only with the compatibility option on"
b.cfg["compat"] = True; b.pings.update({Wl: -1, W2: -1, T: -1}); assert b.via_search([T]) == 0, "no working server: nothing to go through"

# ---- the report: is the address alive for somebody else?
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); SP = srv.getsockname()[1]
answer = {"rep": 0}
def sock_conn(c):
    try:
        c.recv(3); c.sendall(b"\x05\x00"); c.recv(10)
        c.sendall(bytes([5, answer["rep"], 0, 1, 0, 0, 0, 0, 0, 0]))
    finally: c.close()
def sock_loop():
    while True:
        try: c, _ = srv.accept()
        except OSError: return
        threading.Thread(target=sock_conn, args=(c,), daemon=True).start()
threading.Thread(target=sock_loop, daemon=True).start()
dnsfast.PROXY_PORT = None
assert connreport._via_tcp("93.184.216.9", 443) is None, "no VPN connected: not asked"
dnsfast.PROXY_PORT = SP
assert connreport._via_tcp("93.184.216.9", 443) == "open"
answer["rep"] = 5; assert connreport._via_tcp("93.184.216.9", 443) == "refused"
answer["rep"] = 6; assert connreport._via_tcp("93.184.216.9", 443) == "timeout"
dnsfast.PROXY_PORT = None
V = connreport._verdict; bad = {"ok": False, "stage": "tcp", "reason": "closed"}
assert V(False, "timeout", ["1.2.3.4"], [bad], "tls", None, "open") == "BLOCKED_ON_PATH"
assert V(False, "timeout", ["1.2.3.4"], [bad], "tls", None, "refused") == "SERVER_DOWN"
assert V(False, "timeout", ["1.2.3.4"], [bad], "tls", None, None) == "PORT_CLOSED", "without a VPN the old verdict stands"
assert V(False, "timeout", ["1.2.3.4"], [bad], "tls", ("via:x", 500), "open") == "WORKS_VIA_ANOTHER_SERVER"
assert V(False, "timeout", ["1.2.3.4"], [bad], "tls", ("fp-ios", 500), None) == "WORKS_WITH_VARIANT"
print("revive ok")
