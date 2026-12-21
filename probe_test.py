"""The connection test: DNS / SOCKS building blocks work, and the verdict names the broken part."""
import json, os, socket, struct, sys, tempfile, threading
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sharing
from backend import Backend

# -- DNS packet round trip with a hand-made answer (compressed name pointer, one A record)
tid, pkt = sharing._dns_packet("twitter.com")
ans = struct.pack(">HHHHHH", tid, 0x8180, 1, 1, 0, 0) + pkt[12:] + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([104, 244, 42, 1])
assert sharing._dns_first_a(ans) == "104.244.42.1"
assert sharing._dns_first_a(b"junk") == ""
assert sharing._poisoned("10.10.34.35") and sharing._poisoned("192.168.1.1") and not sharing._poisoned("104.244.42.1")

# -- a tiny SOCKS5 server: CONNECT and UDP ASSOCIATE (answers any DNS question with 1.2.3.4)
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); PORT = srv.getsockname()[1]
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("127.0.0.1", 0)); UPORT = udp.getsockname()[1]
def serve():
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            return
        c.recv(3); c.sendall(b"\x05\x00")
        req = c.recv(10)
        if req[1] == 1:
            c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        else:
            c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + UPORT.to_bytes(2, "big"))
            data, addr = udp.recvfrom(2000)
            q = data[10:]
            tid_ = q[:2]
            reply = tid_ + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:] + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([1, 2, 3, 4])
            udp.sendto(b"\x00\x00\x00\x01\x01\x01\x01\x01\x00\x35" + reply, addr)
threading.Thread(target=serve, daemon=True).start()
s = sharing._socks_connect(PORT, "1.1.1.1", 443); s.close()
assert sharing._dns_socks_udp(PORT, "twitter.com") == "1.2.3.4"

# -- the verdict, for four broken situations
b = Backend(); b.state = "on"; b.tun.up_ok = True
b.cfg.update(share_in="Wi-Fi"); b.share._prv = "Local Area Connection* 10"
b.ports = lambda: (PORT, PORT + 1)
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "share_test.py")).read()
FAKE = eval(src[src.index("FAKE = [") + 7:src.index("calls = []")].strip())
for a in FAKE:
    if a["name"] == "Local Area Connection* 10":
        a["ipv4"] = "192.168.137.1"
def fake_ps(script, timeout=45):
    if "Get-NetAdapter" in script and "ConvertTo-Json -InputObject @($out)" in script:
        return 0, json.dumps(FAKE), ""
    return 0, json.dumps({"route": "ZGateTun via 198.18.0.1", "fwd": ["ZGateTun"], "sa": "Running", "ics": ["Wi-Fi:public"],
                          "region": "IR", "dns": [DNSLIST[0]]}), ""
DNSLIST = ["Wi-Fi=192.168.26.1"]

def run(socks, dflt, hot, dsys="104.244.42.1", dics="104.244.42.1", dcf="104.244.42.1"):
    def trace(src=None, sock=None, timeout=8):
        if sock is not None: return socks
        return hot if src == "192.168.137.1" else dflt
    sharing._http_trace = trace
    sharing._dns_udp = lambda server, name, timeout=3.0: dcf if server == "1.1.1.1" else dics
    import socket as _s
    real = _s.gethostbyname; _s.gethostbyname = lambda n: dsys
    try:
        return sharing.probe(b, fake_ps)
    finally:
        _s.gethostbyname = real

sharing.tunmod._route_present = lambda gw: True
OKIP = "5.6.7.8 (DE)"
r = run(OKIP, OKIP, OKIP)
assert "No problem found" in r and "Windows sharing: Wi-Fi:public" in r and "route to an ordinary address: ZGateTun" in r, r
r = run("FAILED (timeout)", OKIP, OKIP)
assert "The VPN itself does not reach the internet" in r
r = run(OKIP, "9.9.9.9 (IR)", OKIP)
assert "leaves WITHOUT the VPN" in r and "TUN routes" in r
r = run(OKIP, OKIP, "9.9.9.9 (IR)")
assert "leaves WITHOUT the VPN (test 4 exits in your own country, IR)" in r
# the real report: the hotspot address exits at another foreign address of the same VPN -> only a note, no alarm
r = run("45.82.13.93 (NL)", "45.82.13.93 (NL)", "185.204.169.137 (DE)")
assert "No problem found" in r and "another address than test 1" in r and "WITHOUT" not in r, r
# an old DNS change that was left on the input adapter is pointed out, with the way to undo it
DNSLIST[0] = "Wi-Fi=1.1.1.1/8.8.8.8"
r = run(OKIP, OKIP, OKIP)
assert 'netsh interface ip set dns name="Wi-Fi" source=dhcp' in r and "left over" in r, r
DNSLIST[0] = "Wi-Fi=192.168.26.1"
r = run(OKIP, OKIP, "FAILED (timed out)")
assert "forwarding into the tunnel is blocked" in r
r = run(OKIP, OKIP, OKIP, dics="10.10.34.35")
assert "DNS is poisoned for the hotspot DNS" in r
# the situation of the real report: routes missing, system DNS poisoned although the core answers correctly
sharing.tunmod._route_present = lambda gw: False
r = run(OKIP, OKIP, OKIP, dsys="10.10.34.36", dcf="10.10.34.36", dics="FAILED (WinError 10054)")
assert "TUN routes (0.0.0.0/1 + 128.0.0.0/1): MISSING" in r
assert "its routes are missing" in r and "DNS is poisoned for this PC (10.10.34.36)" in r and "Nothing answers DNS at the hotspot address" in r, r
sharing.tunmod._route_present = lambda gw: True
# live evidence about the shared devices: nothing seen yet -> the verdict says how to read it; traffic seen -> it is reported
b.share.state = "on"; b.tun.shared_seen = 0
r = run(OKIP, OKIP, OKIP)
assert "not counted (reconnect the VPN once" in r and "No connection from a shared device" not in r, r      # quiet tun2socks: no verdict from a count
b.tun.log_level = "info"
r = run(OKIP, OKIP, OKIP)
assert "connections of shared devices that entered the tunnel: 0" in r and "No connection from a shared device has entered the tunnel yet" in r, r
b.tun.shared_seen, b.tun.shared_last = 7, __import__("time").time() - 3
r = run(OKIP, OKIP, OKIP)
assert "entered the tunnel: 7 - last 3s ago" in r and "No problem found" in r, r
b.share.state = "off"
# own engine: devices joined but none asked for an address -> the verdict says so, and the line about the address server is in
class _D:
    ip, dns, seen, bind_any = "192.168.138.1", "192.168.138.1", 0, False
    def lease_count(self): return 0
b.share.state, b.share._dhcp, b.share.clients = "on", _D(), 2
r = run(OKIP, OKIP, OKIP)
assert "own engine: address server on 192.168.138.1" in r and "none asked the address server for an address" in r, r
_D.seen = 4
r = run(OKIP, OKIP, OKIP); assert "none asked the address server" not in r and "answers sent: 4" in r
b.share.state, b.share._dhcp, b.share.clients = "off", None, 0
print("probe ok")
