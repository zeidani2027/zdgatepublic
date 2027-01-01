"""End-to-end check with the real Xray core: connect, standby failover, core-crash recovery, speed probe.

Used by CI before a release is published (and runnable locally: set ZGATE_XRAY to an xray binary).
Exit code 0 = all good.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import http.server
import urllib.request

os.environ["APPDATA"] = tempfile.mkdtemp()
os.environ["XDG_DATA_HOME"] = os.environ["APPDATA"]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import engine  # noqa: E402
import backend  # noqa: E402

engine.TEST_URL = "http://example.test/x"
engine.SPEED_URL = "http://example.test/f?b=%d"
XRAY = engine.find_xray()
if not XRAY:
    print("xray not found")
    sys.exit(2)

FAILS = []


def check(name, ok, extra=""):
    print(("PASS " if ok else "FAIL ") + name, extra)
    if not ok:
        FAILS.append(name)


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        big = "/f" in self.path
        n = 200000 if big else 1
        self.send_response(200)
        self.send_header("Content-Length", str(n))
        self.end_headers()
        try:
            if big:
                for _ in range(n // 20000):
                    self.wfile.write(b"x" * 20000)
            else:
                self.wfile.write(b"A" if self.server.server_port == 18801 else b"B")
        except OSError:
            pass

    def log_message(self, *a):
        pass


for p in (18801, 18802):
    threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", p), H).serve_forever, daemon=True).start()

uid = "11111111-2222-3333-4444-555555555555"
procs = {}
tmp = tempfile.mkdtemp()
for port, red in ((21011, 18801), (21012, 18802)):
    cfg = {"log": {"loglevel": "none"},
           "inbounds": [{"port": port, "listen": "0.0.0.0", "protocol": "vless",
                         "settings": {"clients": [{"id": uid}], "decryption": "none"}}],
           "outbounds": [{"protocol": "freedom", "settings": {"redirect": "127.0.0.1:%d" % red, "finalRules": [{"action": "allow"}]}}]}
    path = os.path.join(tmp, "s%d.json" % port)
    json.dump(cfg, open(path, "w"))
    procs[port] = subprocess.Popen([XRAY, "run", "-c", path], cwd=os.path.dirname(XRAY),
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(2)


def link(p, n):
    return "vless://%s@127.0.0.2:%d?type=tcp&security=none&encryption=none#%s" % (uid, p, n)


b = backend.Backend(lambda k: None)
b.cfg.update(interval=3, mode="proxy", bypass_ir=False, compat=False)
b.start()
b.import_text(link(21011, "A") + "\n" + link(21012, "B") + "\n" + link(21013, "dead"))
g = b.find_group("manual")
b.test_group(g)
time.sleep(6)
alive = [b.pings.get(l) for l in g["links"]]
check("test: two alive, one dead", alive[0] is not None and alive[0] >= 0 and alive[1] >= 0 and alive[2] < 0, alive)
b.select("manual", link(21011, "A"))
b.connect()
for _ in range(60):
    if b.state == "on":
        break
    time.sleep(0.25)
_s, h = b.ports()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": "http://127.0.0.1:%d" % h}))


def get():
    return opener.open("http://example.test/", timeout=5).read()


try:
    check("connect and fetch through the VPN", b.state == "on" and get() == b"A")
except Exception as e:                                                  # noqa: BLE001
    check("connect and fetch through the VPN", False, e)
for _ in range(40):
    if b.standby:
        break
    time.sleep(0.5)
check("standby server staged", bool(b.standby))
procs[21011].kill()
t = time.time()
while time.time() - t < 40 and not (b.conn and b.conn[1] == link(21012, "B")):
    time.sleep(0.5)
try:
    check("failover after the server died", b.conn[1] == link(21012, "B") and get() == b"B", "%.1fs" % (time.time() - t))
except Exception as e:                                                  # noqa: BLE001
    check("failover after the server died", False, e)
b.core.proc.kill()
t, ok = time.time(), False
while time.time() - t < 45 and not ok:
    time.sleep(1)
    try:
        ok = get() == b"B"
    except Exception:                                                   # noqa: BLE001
        pass
check("recovery after the core crashed", ok, "%.1fs" % (time.time() - t))
sp = engine.http_speed(h, 120000, 10)
check("speed probe works", sp is not None and sp > 0, sp)
check("traffic counters count VPN bytes", b.total_down > 0, b.total_down)
b.disconnect()
b.shutdown()
for p in procs.values():
    p.kill()
print("RESULT:", "OK" if not FAILS else "FAILED: " + ", ".join(FAILS))
sys.exit(1 if FAILS else 0)
