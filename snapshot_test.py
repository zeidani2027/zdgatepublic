"""Lost connection: re-dial the same server first, fail over second; a snapshot says what the situation looks like."""
import os, sys, tempfile, time
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import backend, connreport, dnsfast
from backend import Backend

U = "11111111-2222-3333-4444-555555555555"
L = lambda h, p, n: "vless://%s@%s:%d?security=tls&sni=%s&type=tcp#%s" % (U, h, p, h, n)
CUR, O1, O2 = L("127.0.0.2", 1001, "cur"), L("127.0.0.3", 1002, "o1"), L("127.0.0.4", 1003, "o2")

def setup():
    b = Backend()
    b.cfg["groups"] = [{"id": "g1", "name": "G", "links": [CUR, O1, O2], "url": "", "interval": 0}]
    b.state, b.conn, b.hot = "on", ("g1", CUR), True
    b.cfg["auto_switch"] = True
    b.vpn_down, b.vpn_up, b.t0 = 5 * 1048576, 1048576, time.time() - 240
    return b

# ---- _add_to_pool: a fresh outbound for the same link has a new tag; the newest is reused otherwise
b = setup(); added = []
backend.api_add_outbound = lambda port, tag, ob: added.append(tag) or True
b.api_port = 1
t1 = b._add_to_pool(CUR); t2 = b._add_to_pool(CUR); t3 = b._add_to_pool(CUR, fresh=True); t4 = b._add_to_pool(CUR)
assert t1 == t2 and t3 != t1 and t4 == t3 and added == [t1, t3], (t1, t2, t3, t4, added)

# ---- the ladder
def ladder(redial_ok, fresh_calls=None, repeat=False):
    b = setup(); calls = []
    b.snapshot_async = lambda why: calls.append(("snap", why))
    def hs(gid, link, why, detail="", fresh=False):
        calls.append(("switch", link == CUR, why, fresh)); return redial_ok
    b.hot_switch = hs
    b.fast_failover = lambda: calls.append(("failover",))
    b.on_connection_lost()
    if repeat:
        calls.append(("--",)); b.on_connection_lost()
    return b, calls
b, c = ladder(True)
assert c == [("snap", "the live probe missed twice"), ("switch", True, "w_redial", True)], c
b, c = ladder(False)
assert c[1] == ("switch", True, "w_redial", True) and c[-1] == ("failover",), c
b, c = ladder(False, repeat=True)
assert c.count(("switch", True, "w_redial", True)) == 1 and c[-1] == ("failover",), "one re-dial per 90 s, then straight to a failover"
b = setup(); b.cfg["auto_switch"] = False; seen = []
b.snapshot_async = lambda why: seen.append(why); b.hot_switch = lambda *a, **k: seen.append("switch")
b.on_connection_lost(); assert seen == ["the live probe missed twice"], "with auto-switch off only the snapshot is taken"

# ---- snapshot text
dnsfast.resolve = lambda host, use_cache=True: ["93.184.216.1"]
def probes(ok_cur, tcp_reason="closed"):
    def pd(ip, port, sni, tls, timeout, alpn=None):
        if str(port) == "1001":
            return ({"ip": ip, "stage": "tls", "ok": True, "tcp_ms": 120, "tls_ms": 200, "reason": "open"} if ok_cur else
                    {"ip": ip, "stage": "tcp", "ok": False, "reason": tcp_reason, "err": "refused"})
        return {"ip": ip, "stage": "tcp", "ok": True, "tcp_ms": 90, "reason": "open"}
    connreport.probe_detail = pd
LOG = ["2026/12/30 [Info] app/proxyman/inbound: connection ends > proxy/http: failed to read http request > EOF",
       "2026/12/30 [Info] transport/internet/tcp: failed to dial > dial tcp 1.2.3.4:443: i/o timeout uuid " + U]
b = setup(); b._prep_outbounds = lambda c: [{"protocol": "vless"}]
backend.http_ping = lambda port, timeout=6: None
backend.ping_debug = lambda ob, t: (None, "timeout", LOG)
probes(False)
txt = b.take_snapshot("test")
for need in ("=== Connection lost", "server: cur", "session: up 2", "down 5.0 MB", "direct 127.0.0.2:1001 -> closed at tcp",
             "FAILED (timeout)", "core said: ", "i/o timeout", "main connection now: no answer", "other server", "reading: the server's address does not answer"):
    assert need in txt, (need, txt)
assert U not in txt and "failed to read http request" not in txt, txt

probes(True); backend.ping_debug = lambda ob, t: (430, "ok", [])
txt = b.take_snapshot("test")
assert "new connection through a test core: 430 ms" in txt and "a NEW connection works while the main one did not" in txt, txt
backend.http_ping = lambda port, timeout=6: 300
assert "answers again" in b.take_snapshot("test")
probes(True); backend.http_ping = lambda port, timeout=6: None; backend.ping_debug = lambda ob, t: (None, "timeout", [])
assert "the traffic itself is being cut" in b.take_snapshot("test")
b.state = "off"; assert "(no connection)" in b.take_snapshot("test")

# ---- async: stored, written to the file, only one at a time and not more than once per 30 s
b = setup(); b._prep_outbounds = lambda c: [{"protocol": "vless"}]
backend.http_ping = lambda port, timeout=6: None; backend.ping_debug = lambda ob, t: (None, "timeout", LOG); probes(False)
b.snapshot_async("a"); b.snapshot_async("b")
for _ in range(100):
    if not getattr(b, "_snap_busy", True): break
    time.sleep(0.05)
assert len(b.snapshots) == 1 and "failure-snapshots.txt" in os.listdir(backend.DATA_DIR)
assert "=== Connection lost" in open(os.path.join(backend.DATA_DIR, "failure-snapshots.txt"), encoding="utf-8").read()
b.snapshot_async("again"); time.sleep(0.2); assert len(b.snapshots) == 1, "not within 30 s"
# ---- the report shows them (newest three), without secrets
class RR:
    def __init__(self): self.l = []
    def line(self, s): self.l.append(s)
    def step(self, n, t): self.l.append("STEP %s %s" % (n, t))
rr = RR()
b.snapshots.clear(); [b.snapshots.append("=== Connection lost | n%d\n  server: s%d uuid " % (i, i) + U) for i in range(5)]
connreport.step_snapshots(rr, b)
txt = "\n".join(rr.l)
assert "STEP 4c" in txt and "(3 shown)" in txt and "n4" in txt and "n2" in txt and "n1" not in txt and U not in txt, txt
b2 = setup(); rr = RR(); connreport.step_snapshots(rr, b2)          # nothing in memory: reads the file the first run wrote
assert "=== Connection lost" in "\n".join(rr.l), rr.l
print("snapshot ok")
