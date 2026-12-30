"""ping_debug / the report's core step: a fake core prints a debug log; failures are explained from it."""
import json, os, stat, sys, tempfile
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
fake = os.path.join(tmp, "xray")
open(fake, "w").write('''#!/usr/bin/env python3
import json, socket, sys
cfg = json.load(open(sys.argv[3]))
port = cfg["inbounds"][0]["port"]
addr = json.dumps(cfg["outbounds"])
mode = "late" if "latefail" in addr else "fail" if "failhost" in addr else "ok"
print("2026/12/21 13:00:00.000000 [Info] infra/conf/serial: Reading config", flush=True)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(5)
print("2026/12/21 13:00:00.100000 [Warning] core: Xray started", flush=True)
while True:
    c, _ = s.accept()
    c.recv(4096)
    if mode == "late":
        print("2026/12/21 13:00:01.000000 [Info] app/proxyman/inbound: connection ends > proxy/http: failed to read http request > EOF", flush=True)
        import threading, time
        def later():
            time.sleep(1.5)
            print("2026/12/21 13:00:02.500000 [Info] transport/internet/tcp: failed to dial > dial tcp 1.2.3.4:443: i/o timeout", flush=True)
        threading.Thread(target=later).start()
        c.close(); continue
    if mode == "ok":
        c.sendall(b"HTTP/1.1 204 No Content\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n")
    else:
        print("2026/12/21 13:00:01.000000 [Info] proxy/http/server: failed to dial > transport/internet/tls: tls: failed to verify certificate: x509: certificate is valid for other.example, not failhost.example uuid f5400000-1111-2222-3333-444444444444", flush=True)
        print("2026/12/21 13:00:01.000001 [Info] proxy/http/server: failed to dial > transport/internet/tls: tls: failed to verify certificate: x509: certificate is valid for other.example, not failhost.example uuid f5400000-1111-2222-3333-444444444444", flush=True)
    c.close()
''')
os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
os.environ["ZGATE_XRAY"] = fake
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine, connreport
from backend import Backend

def ob(host):
    return {"protocol": "vless", "settings": {"vnext": [{"address": host, "port": 443, "users": [{"id": "f5400000-1111-2222-3333-444444444444", "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": host}}}

ms, why, lines = engine.ping_debug(ob("good.example"), 5)
assert ms is not None and why == "ok" and any("Xray started" in l for l in lines), (ms, why, lines)
ms, why, lines = engine.ping_debug(ob("failhost.example"), 5)
assert ms is None and why in ("http", "reset", "other"), why
assert any("x509" in l for l in lines)
assert not os.path.exists(os.path.join(engine.DATA_DIR, "run-dbg.json")), "the config with credentials is removed"

# the real reason is awaited, not just the generic "connection ends" line that comes first
ms, why, late_lines = engine.ping_debug(ob("latefail.example"), 5)
assert ms is None and any("i/o timeout" in l for l in late_lines), late_lines
class Rr:
    def __init__(self): self.l = []
    def line(self, s): self.l.append(s)
rr = Rr(); connreport._core_log(rr, late_lines)
assert len(rr.l) == 1 and "i/o timeout" in rr.l[0] and "failed to read http request" not in rr.l[0], rr.l

# the report: a failing server shows what the core said, without secrets and without duplicates
b = Backend()
class R:
    def __init__(self): self.l = []
    def line(self, s): self.l.append(s)
    def bad(self, s): self.l.append("FAIL " + s)
    def ok(self, s): self.l.append("OK " + s)
    def warn(self, s): self.l.append("WARN " + s)
r = R()
connreport._core_log(r, lines)
said = [x for x in r.l if "core said" in x]
assert len(said) == 1 and "x509" in said[0] and "f5400000" not in said[0] and "<uuid>" in said[0], r.l

L = "vless://f5400000-1111-2222-3333-444444444444@failhost.example:443?security=tls&sni=failhost.example&type=tcp#bad"
G = "vless://f5400000-1111-2222-3333-444444444444@good.example:443?security=tls&sni=good.example&type=tcp#good"
connreport.dnsfast.resolve = lambda host, use_cache=True: ["93.184.216.34"]
connreport.dnsfast.system_resolve = lambda host: ["93.184.216.34"]
connreport.probe_detail = lambda ip, port, sni, tls, timeout, alpn=None: {"ip": ip, "stage": "tls", "ok": False, "reason": "tls", "tcp_ms": 20,
    "err": "SSLError [1]: [SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1010)"}
txt = connreport.run(b, [L, G], app_version="test")
assert "core test FAILED" in txt and "core said:" in txt and "x509" in txt, txt[-1500:]
assert "core test through the real core:" in txt                     # the good one
assert "VERDICT: WORKS" in txt
assert "not TLS" in txt and "trust the core test" in txt
assert "[FAIL] direct" not in txt, "a handshake failure of the Python probe is only a warning"
assert "f5400000" not in txt
# verdicts, including Reality
ok_t = {"ok": True, "stage": "tls", "reason": "open"}; bad_tls = {"ok": False, "stage": "tls", "reason": "tls"}
V = connreport._verdict
assert V(False, "timeout", ["1.2.3.4"], [ok_t], "reality", None) == "REALITY_DECOY"
assert V(False, "timeout", ["1.2.3.4"], [bad_tls], "reality", None) == "REALITY_SILENT"
assert V(False, "timeout", ["1.2.3.4"], [ok_t], "tls", None) == "REACHABLE_BUT_PROTOCOL_FAILS"
assert V(False, "timeout", ["1.2.3.4"], [bad_tls], "tls", None) == "TLS_CUT"
assert V(True, "ok", ["1.2.3.4"], [bad_tls], "reality", None) == "WORKS"
print("ping debug ok")
