"""The DNS helper forwards questions through the VPN core and caches good answers."""
import os, socket, struct, sys, tempfile, threading
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dnsproxy, sharing

asked = []
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); PORT = srv.getsockname()[1]
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("127.0.0.1", 0)); UPORT = udp.getsockname()[1]
def serve():                                   # a SOCKS5 server that answers any DNS question with 1.2.3.4
    while True:
        try: c, _ = srv.accept()
        except OSError: return
        c.recv(3); c.sendall(b"\x05\x00"); c.recv(10)
        c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + UPORT.to_bytes(2, "big"))
        data, addr = udp.recvfrom(2000)
        assert data[4:8] == bytes([1, 1, 1, 1]) and data[8:10] == b"\x00\x35"          # asks 1.1.1.1:53
        q = data[10:]; asked.append(q)
        reply = q[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:] + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([1, 2, 3, 4])
        udp.sendto(b"\x00\x00\x00\x01\x01\x01\x01\x01\x00\x35" + reply, addr)
threading.Thread(target=serve, daemon=True).start()

p = dnsproxy.DnsProxy("127.0.0.1", PORT, port=0)
assert p.start()
host = ("127.0.0.1", p.sock.getsockname()[1])
def ask(name):
    tid, pkt = sharing._dns_packet(name)
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(5); c.sendto(pkt, host)
    data, _ = c.recvfrom(1500); c.close()
    assert data[:2] == pkt[:2]                                           # same transaction id
    return sharing._dns_first_a(data)
assert ask("twitter.com") == "1.2.3.4"
assert ask("twitter.com") == "1.2.3.4" and len(asked) == 1                # second answer came from the cache
assert ask("youtube.com") == "1.2.3.4" and len(asked) == 2
# the port is taken: start() says no instead of raising
q = dnsproxy.DnsProxy("127.0.0.1", PORT, port=host[1])
assert q.start() is False and q.err
p.stop()
# the core is unreachable: no answer is sent (the device simply retries) and nothing crashes
dead = dnsproxy.DnsProxy("127.0.0.1", 9, port=0); assert dead.start()
assert dead._ask(b"\x00" * 20, timeout=1.0) is None
dead.stop()

# -- the manual proxy relay passes bytes both ways to the core's local proxy
echo = socket.socket(); echo.bind(("127.0.0.1", 0)); echo.listen(5); EPORT = echo.getsockname()[1]
def echo_srv():
    while True:
        try: c, _ = echo.accept()
        except OSError: return
        def one(c=c):
            while True:
                d = c.recv(1000)
                if not d: break
                c.sendall(d.upper())
            c.close()
        threading.Thread(target=one, daemon=True).start()
threading.Thread(target=echo_srv, daemon=True).start()
rl = dnsproxy.TcpRelay("127.0.0.1", 0, EPORT)
assert rl.start() and rl.port
c = socket.create_connection(("127.0.0.1", rl.port), timeout=5)
c.sendall(b"hello vpn"); assert c.recv(100) == b"HELLO VPN"
c.sendall(b" again"); assert c.recv(100) == b" AGAIN"
c.close()
busy = dnsproxy.TcpRelay("127.0.0.1", rl.port, EPORT); assert busy.start() is False and busy.err
rl.stop()
gone = dnsproxy.TcpRelay("127.0.0.1", 0, 9); assert gone.start()
c = socket.create_connection(("127.0.0.1", gone.port), timeout=5); c.settimeout(5)
assert c.recv(10) == b""                        # the core is not there: the connection is simply closed
gone.stop()
print("dns ok")
