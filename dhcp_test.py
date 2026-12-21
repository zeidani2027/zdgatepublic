"""The DHCP server answers like a real one: DISCOVER/OFFER, REQUEST/ACK, renew, release, decline, NAK, and never crashes."""
import os, random, socket, struct, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dhcpd

def packet(mt, mac, xid=1, ciaddr="0.0.0.0", opts=None, flags=0x8000, giaddr="0.0.0.0", htype=1, hlen=6):
    o = bytes([53, 1, mt])
    for code, val in (opts or {}).items():
        o += bytes([code, len(val)]) + val
    head = struct.pack("!BBBBIHH4s4s4s4s", 1, htype, hlen, 0, xid, 0, flags, socket.inet_aton(ciaddr), b"\0" * 4, b"\0" * 4, socket.inet_aton(giaddr))
    return head + mac + b"\0" * 10 + b"\0" * 192 + dhcpd.MAGIC + o + b"\xff"

def answer(srv, data):
    out = srv.handle(data)
    return (dhcpd.parse(out[0]), out[1], out[0]) if out else None

M1, M2, M3 = b"\xaa\xbb\xcc\x00\x00\x01", b"\xaa\xbb\xcc\x00\x00\x02", b"\xaa\xbb\xcc\x00\x00\x03"
now = [1000.0]
srv = dhcpd.DhcpServer("192.168.138.1", clock=lambda: now[0])

# --- a normal conversation
r = answer(srv, packet(dhcpd.DISCOVER, M1, xid=7))
rep, dest, raw = r
assert rep["op"] == 2 and rep["xid"] == 7 and rep["opts"][53] == bytes([dhcpd.OFFER]) and dest == ("255.255.255.255", 68)
yi = socket.inet_ntoa(raw[16:20]); assert yi == "192.168.138.10", yi
o = rep["opts"]
assert socket.inet_ntoa(o[54]) == "192.168.138.1" and socket.inet_ntoa(o[1]) == "255.255.255.0"
assert socket.inet_ntoa(o[3]) == "192.168.138.1" and socket.inet_ntoa(o[6]) == "192.168.138.1"      # the PC is router and DNS
assert struct.unpack("!I", o[51])[0] == 3600 and struct.unpack("!I", o[58])[0] == 1800
assert len(raw) >= 300 and raw[28:34] == M1 and raw[236:240] == dhcpd.MAGIC
assert srv.lease_count() == 0                                           # an offer is not yet a lease
rq = packet(dhcpd.REQUEST, M1, xid=8, opts={50: socket.inet_aton("192.168.138.10"), 54: socket.inet_aton("192.168.138.1")})
rep, dest, raw = answer(srv, rq)
assert rep["opts"][53] == bytes([dhcpd.ACK]) and socket.inet_ntoa(raw[16:20]) == "192.168.138.10" and srv.lease_count() == 1

# --- a second device gets another address, the first keeps its own
rep, _, raw = answer(srv, packet(dhcpd.DISCOVER, M2))
assert socket.inet_ntoa(raw[16:20]) == "192.168.138.11"
answer(srv, packet(dhcpd.REQUEST, M2, opts={50: socket.inet_aton("192.168.138.11")}))
assert srv.lease_count() == 2
rep, _, raw = answer(srv, packet(dhcpd.DISCOVER, M1)); assert socket.inet_ntoa(raw[16:20]) == "192.168.138.10"

# --- renewing: unicast straight to the device
rep, dest, raw = answer(srv, packet(dhcpd.REQUEST, M1, ciaddr="192.168.138.10", flags=0))
assert rep["opts"][53] == bytes([dhcpd.ACK]) and dest == ("192.168.138.10", 68)

# --- asking for an address someone else holds: NAK, broadcast
rep, dest, raw = answer(srv, packet(dhcpd.REQUEST, M3, opts={50: socket.inet_aton("192.168.138.10")}))
assert rep["opts"][53] == bytes([dhcpd.NAK]) and dest == ("255.255.255.255", 68) and 3 not in rep["opts"]
rep, dest, raw = answer(srv, packet(dhcpd.REQUEST, M3, opts={50: socket.inet_aton("10.0.0.5")}))     # outside the pool
assert rep["opts"][53] == bytes([dhcpd.NAK])

# --- another DHCP server was chosen: stay quiet and let go of the offer
answer(srv, packet(dhcpd.DISCOVER, M3))
assert answer(srv, packet(dhcpd.REQUEST, M3, opts={54: socket.inet_aton("192.168.26.1")})) is None
assert M3 not in srv.offers

# --- release frees the address, decline blacklists it
assert answer(srv, packet(dhcpd.RELEASE, M2)) is None and srv.lease_count() == 1
rep, _, raw = answer(srv, packet(dhcpd.DISCOVER, M3)); assert socket.inet_ntoa(raw[16:20]) == "192.168.138.11"     # M2's old address is free again
answer(srv, packet(dhcpd.REQUEST, M3, opts={50: socket.inet_aton("192.168.138.11")}))
assert answer(srv, packet(dhcpd.DECLINE, M3)) is None and "192.168.138.11" in srv.bad
rep, _, raw = answer(srv, packet(dhcpd.DISCOVER, M3)); assert socket.inet_ntoa(raw[16:20]) == "192.168.138.12"   # never the refused one

# --- inform: options only, no address and no lease time
rep, dest, raw = answer(srv, packet(dhcpd.INFORM, M3, ciaddr="192.168.138.50", flags=0))
assert rep["opts"][53] == bytes([dhcpd.ACK]) and 51 not in rep["opts"] and 6 in rep["opts"] and dest == ("192.168.138.50", 68)

# --- time: an old lease is given away again after it expired; the pool can run out
now[0] += 4000
assert srv.lease_count() == 0
small = dhcpd.DhcpServer("192.168.140.1", first=10, last=11, clock=lambda: now[0])
for i, m in enumerate((M1, M2)):
    answer(small, packet(dhcpd.REQUEST, m, opts={50: socket.inet_aton("192.168.140.%d" % (10 + i))}))
assert answer(small, packet(dhcpd.DISCOVER, M3)) is None                  # full: no offer
now[0] += 4000
assert answer(small, packet(dhcpd.DISCOVER, M3)) is not None              # after the leases ran out there is room

# --- things that must be ignored
assert srv.handle(b"") is None and srv.handle(b"\0" * 300) is None
assert srv.handle(packet(dhcpd.DISCOVER, M1, giaddr="10.1.1.1")) is None     # relayed requests are not for a home hotspot
assert srv.handle(packet(dhcpd.DISCOVER, M1, htype=6)) is None
bad_reply = bytearray(packet(dhcpd.DISCOVER, M1)); bad_reply[0] = 2; assert srv.handle(bytes(bad_reply)) is None
# noise: random bytes and every truncation of a good packet never raise
rnd = random.Random(5)
good = packet(dhcpd.REQUEST, M1, opts={50: socket.inet_aton("192.168.138.20"), 12: b"phone"})
for _ in range(3000):
    blob = bytearray(rnd.choice([good, packet(dhcpd.DISCOVER, M2)]))
    for _k in range(rnd.randint(0, 6)):
        blob[rnd.randrange(len(blob))] = rnd.randrange(256)
    try: srv.handle(bytes(blob[:rnd.randint(0, len(blob))]))
    except Exception as e: raise SystemExit("DHCP server raised on noise: %r" % e)
for n in range(len(good) + 1):
    srv.handle(good[:n])

# --- over a real UDP socket (loopback): a device and the server talk to each other
cl = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); cl.bind(("127.0.0.1", 0)); cl.settimeout(3)
live = dhcpd.DhcpServer("192.168.150.1", port=0, bind_ip="127.0.0.1", reply=("127.0.0.1", cl.getsockname()[1]))
assert live.start(); port = live.port
cl.sendto(packet(dhcpd.DISCOVER, M1, xid=99), ("127.0.0.1", port))
data, _ = cl.recvfrom(2000); p = dhcpd.parse(data)
assert p["opts"][53] == bytes([dhcpd.OFFER]) and p["xid"] == 99 and socket.inet_ntoa(data[16:20]) == "192.168.150.10"
cl.sendto(packet(dhcpd.REQUEST, M1, xid=100, opts={50: socket.inet_aton("192.168.150.10")}), ("127.0.0.1", port))
data, _ = cl.recvfrom(2000); assert dhcpd.parse(data)["opts"][53] == bytes([dhcpd.ACK]) and live.lease_count() == 1 and live.seen == 2
cl.sendto(b"garbage", ("127.0.0.1", port)); time.sleep(0.2)            # still alive after garbage
cl.sendto(packet(dhcpd.DISCOVER, M2, xid=101), ("127.0.0.1", port)); data, _ = cl.recvfrom(2000)
assert socket.inet_ntoa(data[16:20]) == "192.168.150.11"
busy = dhcpd.DhcpServer("127.0.0.1", port=port, bind_ip="127.0.0.1"); assert busy.start() is False and busy.err
live.stop()

# --- the fallback: listen on every address, but only answer devices that the hotspot lists
allowed = {M1}
sv = dhcpd.DhcpServer("192.168.151.1", allow=lambda: allowed)
assert answer(sv, packet(dhcpd.DISCOVER, M1)) is not None and sv.handle(packet(dhcpd.DISCOVER, M2)) is None
allowed.add(M2); assert answer(sv, packet(dhcpd.DISCOVER, M2)) is not None
cl2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); cl2.bind(("127.0.0.1", 0)); cl2.settimeout(3)
any_srv = dhcpd.DhcpServer("192.168.152.1", port=0, bind_ip="127.0.0.1", bind_any=True,
                           reply=("127.0.0.1", cl2.getsockname()[1]), allow=lambda: {M1})
assert any_srv.start() and any_srv.tx is not any_srv.sock
cl2.sendto(packet(dhcpd.DISCOVER, M2), ("127.0.0.1", any_srv.port)); time.sleep(0.3)           # a stranger: no answer
cl2.settimeout(0.5)
try: cl2.recvfrom(2000); raise SystemExit("answered a device that is not on the hotspot")
except socket.timeout: pass
cl2.settimeout(3)
cl2.sendto(packet(dhcpd.DISCOVER, M1, xid=5), ("127.0.0.1", any_srv.port))
data, src = cl2.recvfrom(2000); assert dhcpd.parse(data)["xid"] == 5 and socket.inet_ntoa(data[16:20]) == "192.168.152.10"
any_srv.stop()
print("dhcp ok")
