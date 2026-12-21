"""Real end-to-end check of the sing-box protocols (TUIC v5, AnyTLS, Hysteria 1) through ZGate's own code.

A real sing-box acts as the server (self-signed certificate, direct outbound); the links are the ones ZGate
would import. Needs sing-box (ZGATE_SINGBOX or core/sing-box) and openssl. Prints RESULT: OK / FAILED.
"""
import json, os, subprocess, sys, tempfile, threading, time, http.server

os.environ.setdefault("APPDATA", tempfile.mkdtemp())
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine, parsers, sbcore                                    # noqa: E402

exe = sbcore.find_singbox()
if not exe:
    print("SKIP no sing-box core found")
    sys.exit(0)

tmp = tempfile.mkdtemp()
crt, key = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
subprocess.check_call(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                       "-days", "2", "-subj", "/CN=zgate.test"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "1")
        self.end_headers()
        self.wfile.write(b"A")

    def log_message(self, *a):
        pass


web = http.server.ThreadingHTTPServer(("127.0.0.1", 18801), H)
threading.Thread(target=web.serve_forever, daemon=True).start()
engine.TEST_URL = "http://127.0.0.1:18801/x"

UUID = "11111111-2222-3333-4444-555555555555"
tls = {"enabled": True, "server_name": "zgate.test", "certificate_path": crt, "key_path": key}
servers = [
    ({"type": "tuic", "tag": "s1", "listen": "127.0.0.1", "listen_port": 24443,
      "users": [{"uuid": UUID, "password": "pw"}], "tls": dict(tls, alpn=["h3"])},
     "tuic://%s:pw@127.0.0.1:24443?sni=zgate.test&alpn=h3&allow_insecure=1#tuic" % UUID),
    ({"type": "anytls", "tag": "s2", "listen": "127.0.0.1", "listen_port": 24444,
      "users": [{"password": "secret"}], "tls": tls},
     "anytls://secret@127.0.0.1:24444?sni=zgate.test&insecure=1#anytls"),
    ({"type": "hysteria", "tag": "s3", "listen": "127.0.0.1", "listen_port": 24445, "up_mbps": 100, "down_mbps": 100,
      "users": [{"auth_str": "hy-auth"}], "tls": dict(tls, alpn=["h3"])},
     "hysteria://127.0.0.1:24445?auth=hy-auth&peer=zgate.test&insecure=1&upmbps=50&downmbps=100#hysteria"),
]
cfg = {"log": {"level": "error"}, "inbounds": [s[0] for s in servers], "outbounds": [{"type": "direct", "tag": "d"}],
       "route": {"final": "d"}}
cp = os.path.join(tmp, "server.json")
json.dump(cfg, open(cp, "w"))
srv = subprocess.Popen([exe, "run", "-c", cp], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
time.sleep(2.5)
bad = 0
if srv.poll() is not None:
    print("FAIL server did not start:", (srv.stdout.read() or b"").decode()[-400:])
    sys.exit(1)

obs = [parsers.parse_link(s[1])["outbound"] for s in servers]
res, why = {}, {}
engine.ping_many(obs, lambda i, ms: res.__setitem__(i, ms), timeout=8,
                 why_cb=lambda i, w: why.__setitem__(i, w))
for i, (_s, link) in enumerate(servers):
    ok = res.get(i) is not None
    bad += 0 if ok else 1
    print("PASS" if ok else "FAIL", link.split("://")[0], res.get(i), why.get(i))
srv.kill()
sbcore.stop_all()
print("RESULT:", "OK" if not bad else "FAILED")
sys.exit(1 if bad else 0)
