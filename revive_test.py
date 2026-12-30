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
b = Backend(); b.cfg["fast_dns"] = False; b.cfg["variants"] = {}
assert "compat" not in b.cfg, "no compatibility switch any more: the search is always on"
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
calls = []
def counting(winners):
    f = fake_ping(winners)
    def g(obs, cb, **k): calls.append(len(obs)); return f(obs, cb, **k)
    return g
backend.ping_many = counting(lambda o: False)
assert b.compat_search([T]) == 0 and T not in b.cfg["variants"]
assert len(calls) == 2, "usual variants, then the long tail"
n = len(calls)
assert b.compat_search([T]) == 0 and len(calls) == n, "a server nothing revived rests: no new search right away"
fp_of = lambda o: (o.get("streamSettings") or {}).get("tlsSettings", {}).get("fingerprint")
backend.ping_many = counting(lambda o: fp_of(o) == "android")
assert b.compat_search([T], force=True) == 1 and b.cfg["variants"][T] == "fp-android", b.cfg["variants"]
assert b.pings[T] == 400 and b.why[T] == "ok" and T not in b._revive_next, "found: the rest period ends"
# the rest grows: 30 min, 1 h, 2 h ... up to 6 h
import time as _t
backend.ping_many = counting(lambda o: False)
b._revive_next.pop(T, None)
for k, want in enumerate((1800, 3600, 7200, 14400, 21600, 21600), 1):
    b.compat_search([T], force=True)
    left = b._revive_next[T][0] - _t.time()
    assert abs(left - want) < 5 and b._revive_next[T][1] == k, (k, left, b._revive_next[T])
# the long tail is only used for servers the usual variants did not revive
b.cfg["variants"] = {}; b._revive_next.clear(); ext_seen = []
def usual_works(o): ext_seen.append(fp_of(o)); return fp_of(o) == "firefox"
backend.ping_many = fake_ping(usual_works)
assert b.compat_search([T]) == 1 and b.cfg["variants"][T] == "fp-firefox" and "android" not in ext_seen

b.cfg["variants"] = {}; b.pings[T] = -1
backend.ping_many = fake_ping(lambda o: "_via" in o)
assert b.via_search([T]) == 1 and b.cfg["variants"][T] == compat.VIA + Wl, "the best working server carries it"
b.cfg["variants"] = {}; b.pings.update({Wl: -1, W2: -1, T: -1}); b._via_next.clear()
assert b.via_search([T]) == 0, "no working server: nothing to go through"
b.pings.update({Wl: 300, W2: 900}); backend.ping_many = fake_ping(lambda o: False)
assert b.via_search([T]) == 0 and T in b._via_next
backend.ping_many = fake_ping(lambda o: "_via" in o)
assert b.via_search([T]) == 0, "rests after a failure"
assert b.via_search([T], force=True) == 1

# ---- simplify: an extra method that is no longer needed is dropped, one that is still needed stays
b.cfg["variants"] = {T: "fp-android", Wl: compat.VIA + W2}
b.pings.update({T: 700, Wl: 800, W2: 900}); b._simplified.clear()
plain_ms = {}
def plain_answers(obs, cb, **k):
    for i, o in enumerate(obs):
        cb(i, plain_ms.get((o["settings"]["vnext"][0]["address"]), None))
backend.ping_many = plain_answers
plain_ms.update({"127.0.0.2": 650})                      # T works plainly again, Wl (via) does not
assert b.simplify_variants([T, Wl]) == 1
assert T not in b.cfg["variants"] and b.pings[T] == 650 and Wl in b.cfg["variants"]
assert b.simplify_variants([T, Wl]) == 0, "not asked again right away"
b._simplified[Wl] -= 1900                                # a via method is re-checked after 30 minutes
plain_ms.update({"127.0.0.3": 500})
assert b.simplify_variants([Wl]) == 1 and Wl not in b.cfg["variants"] and b.pings[Wl] == 500
# plain is clearly worse than the method it replaces: keep the method
b.cfg["variants"] = {T: "fp-android"}; b.pings[T] = 300; b._simplified.clear(); plain_ms["127.0.0.2"] = 2500
assert b.simplify_variants([T]) == 0 and b.cfg["variants"][T] == "fp-android"
b.pings[T] = -1; b._simplified.clear(); assert b.simplify_variants([T]) == 0, "dead servers are the search's job"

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

# ---- a server that works with almost any method is only SLOW: no method is remembered, it stays alive
b.cfg["variants"] = {}; b._revive_next.clear(); b.pings[T] = -1; b.why[T] = "timeout"
backend.ping_many = lambda obs, cb, **k: [cb(i, 3000 + 100 * i) for i in range(len(obs))]
n = b.compat_search([T])
assert T not in b.cfg["variants"], "no arbitrary method is remembered"
assert b.pings[T] >= 3000 and b.why[T] == "ok" and T not in b._revive_next, (b.pings[T], b.why[T])
assert n == 1
# ... and when only a few work, the SIMPLEST one that is not much slower than the fastest is chosen
b.cfg["variants"] = {}; b.pings[T] = -1; b._revive_next.clear()
names_seen = []
def few(obs, cb, **k):
    for i, o in enumerate(obs):
        fp = fp_of(o)
        cb(i, 520 if fp == "firefox" else 300 if fp == "ios" else None)
backend.ping_many = few
assert b.compat_search([T]) == 1 and b.cfg["variants"][T] == "fp-firefox", "520 ms with the earlier method beats 300 ms with a later one (<= 30% + 200 ms)"
b.cfg["variants"] = {}; b._revive_next.clear()
def far(obs, cb, **k):
    for i, o in enumerate(obs):
        fp = fp_of(o)
        cb(i, 1500 if fp == "firefox" else 300 if fp == "ios" else None)
backend.ping_many = far
assert b.compat_search([T]) == 1 and b.cfg["variants"][T] == "fp-ios", "a method that is much faster wins"

# ---- report: slow vs dead, one summary of the variants
class R:
    def __init__(self): self.l = []
    def line(self, s): self.l.append(s)
    def bad(self, s): self.l.append("FAIL " + s)
    def ok(self, s): self.l.append("OK " + s)
    def warn(self, s): self.l.append("WARN " + s)
    def info(self, s): self.l.append("INFO " + s)
calls = []
def pd(ob, timeout):
    calls.append(timeout)
    return (None, "timeout", ["x"]) if timeout == 8 else (2100, "ok", [])
engine.ping_debug = pd
r = R(); ms, why = connreport._core(r, b, T, {"protocol": "vless"}, None)
assert (ms, why) == (2100, "slow") and calls == [8, 22] and any("only slow" in x for x in r.l), r.l
engine.ping_debug = lambda ob, timeout: (None, "timeout", ["[Info] transport: dial tcp 1.2.3.4:443: i/o timeout"])
r = R(); ms, why = connreport._core(r, b, T, {"protocol": "vless"}, None)
assert ms is None and any("core said" in x and "i/o timeout" in x for x in r.l) and any("still no answer after 22 s" in x for x in r.l)

def all_work(obs, cb, **k): [cb(i, 4000 + i) for i in range(len(obs))]
engine.ping_many = all_work
r = R(); out = connreport._variants(r, b, T, vl("h.example", 443))
assert out and out[0] == "plain-slow" and any("only slow" in x for x in r.l), (out, r.l[:6])
assert connreport._verdict(False, "timeout", ["1.2.3.4"], [{"ok": True, "stage": "tls"}], "tls", out) == "SLOW_BUT_ALIVE"
print("revive ok")
