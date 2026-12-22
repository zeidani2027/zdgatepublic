"""Names the system DNS cannot give: plain DNS over TCP (UDP is poisoned), DoH, and the VPN's SOCKS port."""
import base64, http.server, os, socket, ssl, struct, subprocess, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dnsfast as D

# ---- wire format round trip
qid, q = D._wire_query("poisoned.test")
def answer(q, ip):
    qid = q[:2]
    return qid + b"\x81\x80" + b"\x00\x01\x00\x01\x00\x00\x00\x00" + q[12:] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
assert D._wire_parse(answer(q, "93.184.216.9"), qid) == ["93.184.216.9"]
assert D._wire_parse(answer(q, "93.184.216.9"), qid ^ 1) == [], "an answer to another query is ignored"
nx = bytearray(answer(q, "93.184.216.9")); nx[3] |= 3
assert D._wire_parse(bytes(nx), qid) == [], "NXDOMAIN gives nothing"

# ---- fake resolvers on one port: UDP poisoned, TCP honest
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("127.0.0.1", 0)); PORT = udp.getsockname()[1]
tcp = socket.socket(); tcp.bind(("127.0.0.1", PORT)); tcp.listen(20)
def name_of(q):
    i, out = 12, []
    while q[i]:
        out.append(q[i + 1:i + 1 + q[i]].decode()); i += 1 + q[i]
    return ".".join(out)
REAL = {"poisoned.test": "93.184.216.9", "vpn.test": "93.184.216.20", "doh.test": "93.184.216.30"}
def udp_loop():
    while True:
        try: data, addr = udp.recvfrom(2048)
        except OSError: return
        udp.sendto(answer(data, "10.10.34.5"), addr)                  # injected block-page address
def read_dns(c):
    n = struct.unpack("!H", c.recv(2))[0]; b = b""
    while len(b) < n: b += c.recv(n - len(b))
    return b
def tcp_conn(c):
    try:
        q = read_dns(c); ip = REAL.get(name_of(q))
        if ip: r = answer(q, ip)
        else:
            r = bytearray(answer(q, "0.0.0.0")); r[3] |= 3; r = bytes(r)
        c.sendall(struct.pack("!H", len(r)) + r)
    except OSError: pass
    finally: c.close()
def tcp_loop():
    while True:
        try: c, _ = tcp.accept()
        except OSError: return
        threading.Thread(target=tcp_conn, args=(c,), daemon=True).start()
threading.Thread(target=udp_loop, daemon=True).start(); threading.Thread(target=tcp_loop, daemon=True).start()

D.DNS_PORT, D.UDP_SERVERS, D.TCP_SERVERS = PORT, ("127.0.0.1",), ("127.0.0.1",)
D.DOH_ENDPOINTS, D.DOH = (), ()
D.system_resolve = lambda host: ["10.10.34.9"] if host == "poisoned.test" else []

# ---- 1) system DNS injected / failing: TCP gives the truth, the poisoned UDP answer is dropped
assert D.resolve("poisoned.test", use_cache=False) == ["93.184.216.9"]
assert D.fallback_resolve("poisoned.test")[1].startswith("tcp53")
# ---- 2) unknown name: nothing, and the failure is remembered briefly (many servers share a name)
t = time.time(); assert D.resolve("nothing.test") == []; first = time.time() - t
t = time.time(); assert D.resolve("nothing.test") == []; assert time.time() - t < 0.05 or time.time() - t < first
# ---- 3) probe_methods lists every channel for the report
res = D.probe_methods("poisoned.test", timeout=2)
names = [r[0] for r in res]
assert "tcp53 127.0.0.1" in names and "udp53 127.0.0.1" in names
assert [r for r in res if r[0] == "tcp53 127.0.0.1"][0][1] == ["93.184.216.9"]
assert [r for r in res if r[0] == "udp53 127.0.0.1"][0][1] is None, "the poisoned UDP answer is not usable"

# ---- 4) through the VPN: a SOCKS5 port that carries the TCP DNS exchange
socks = socket.socket(); socks.bind(("127.0.0.1", 0)); socks.listen(5); SP = socks.getsockname()[1]
def socks_conn(c):
    try:
        assert c.recv(3) == b"\x05\x01\x00"; c.sendall(b"\x05\x00")
        req = c.recv(10); assert req[:4] == b"\x05\x01\x00\x01" and req[4:8] == socket.inet_aton("1.1.1.1")
        c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        tcp_conn(c)
    except Exception: c.close()
def socks_loop():
    while True:
        try: c, _ = socks.accept()
        except OSError: return
        threading.Thread(target=socks_conn, args=(c,), daemon=True).start()
threading.Thread(target=socks_loop, daemon=True).start()
D.TCP_SERVERS = D.UDP_SERVERS = ()                                   # only the VPN can answer now
assert D.resolve("vpn.test", use_cache=False) == [], "without the VPN there is no channel"
D.PROXY_PORT = SP
ips, via = D.fallback_resolve("vpn.test")
assert ips == ["93.184.216.20"] and via == "vpn tcp 1.1.1.1", (ips, via)
D.PROXY_PORT = None

# ---- 5) DoH (binary form) with another name in the handshake than in the request
tmp = tempfile.mkdtemp()
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", tmp + "/k.pem", "-out", tmp + "/c.pem",
                "-days", "2", "-subj", "/CN=doh.example"], check=True, capture_output=True)
seen = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        seen["host"], seen["accept"] = self.headers["Host"], self.headers["Accept"]
        raw = self.path.split("dns=")[1]; qq = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        body = answer(qq, REAL.get(name_of(qq), "93.184.216.99"))
        self.send_response(200); self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sc.load_cert_chain(tmp + "/c.pem", tmp + "/k.pem")
srv.socket = sc.wrap_socket(srv.socket, server_side=True)
threading.Thread(target=srv.serve_forever, daemon=True).start()
D.DOH_PORT = srv.server_address[1]
real_ctx = D.ssl.create_default_context
def lax():
    c = real_ctx(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE; return c
D.ssl.create_default_context = lax                                   # the test certificate is self-signed
D.DOH_ENDPOINTS = (("127.0.0.1", "front.example", "cloudflare-dns.com"),)
ips, via = D.fallback_resolve("doh.test")
assert ips == ["93.184.216.30"] and via.startswith("doh 127.0.0.1") and "-> cloudflare-dns.com" in via, (ips, via)
assert seen["host"] == "cloudflare-dns.com" and seen["accept"] == "application/dns-message", seen
D.ssl.create_default_context = real_ctx                              # now with real verification: the test cert is unknown
seen.clear()
ips, via = D.fallback_resolve("doh.test")
assert ips == ["93.184.216.30"] and via.startswith("doh 127.0.0.1"), (ips, via)
assert seen["host"] == "cloudflare-dns.com", "answered after the unverified retry"
print("dns fallback ok")
