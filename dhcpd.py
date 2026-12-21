"""A small DHCP server for the hotspot that Zdgate makes itself (hosted network, no Windows sharing).

It hands out an address, the PC as router and the PC as DNS server to every device that joins the hotspot.
Only what home devices ask for is implemented (DISCOVER, REQUEST, RELEASE, DECLINE, INFORM), RFC 2131 / 2132.
"""
import socket
import struct
import threading
import time

from dnsproxy import _fw

MAGIC = b"\x63\x82\x53\x63"
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = 1, 2, 3, 4, 5, 6, 7, 8
RULE = "Zdgate Share DHCP"


def ip2b(ip):
    return socket.inet_aton(ip)


def b2ip(b):
    return socket.inet_ntoa(b)


def parse(data):
    """-> dict(op, xid, flags, ciaddr, giaddr, mac, opts) or None for anything that is not a usable DHCP packet."""
    if len(data) < 240 or data[236:240] != MAGIC:
        return None
    op, htype, hlen, _hops, xid, _secs, flags, ciaddr, _yi, _si, giaddr = struct.unpack("!BBBBIHH4s4s4s4s", data[:28])
    if htype != 1 or hlen != 6:
        return None
    mac = data[28:34]
    opts, i = {}, 240
    while i < len(data):
        code = data[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(data):
            return None
        ln = data[i + 1]
        if i + 2 + ln > len(data):
            return None
        opts[code] = data[i + 2:i + 2 + ln]
        i += 2 + ln
    return {"op": op, "xid": xid, "flags": flags, "ciaddr": b2ip(ciaddr), "giaddr": b2ip(giaddr),
            "mac": mac, "opts": opts}


def build(op_type, req, yiaddr, server_ip, fields):
    """A reply packet.  fields: mask, router, dns, lease (seconds or None), broadcast."""
    flags = req["flags"]
    head = struct.pack("!BBBBIHH4s4s4s4s", 2, 1, 6, 0, req["xid"], 0, flags, ip2b("0.0.0.0"), ip2b(yiaddr),
                       ip2b(server_ip) if op_type != NAK else ip2b("0.0.0.0"), ip2b("0.0.0.0"))
    body = head + req["mac"] + b"\0" * 10 + b"\0" * 64 + b"\0" * 128 + MAGIC
    o = bytes([53, 1, op_type]) + bytes([54, 4]) + ip2b(server_ip)
    if op_type != NAK:
        lease = fields.get("lease")
        if lease:
            o += bytes([51, 4]) + struct.pack("!I", lease)
            o += bytes([58, 4]) + struct.pack("!I", lease // 2)
            o += bytes([59, 4]) + struct.pack("!I", lease * 7 // 8)
        o += bytes([1, 4]) + ip2b(fields["mask"])
        o += bytes([3, 4]) + ip2b(fields["router"])
        o += bytes([6, 4]) + ip2b(fields["dns"])
        o += bytes([28, 4]) + ip2b(fields["broadcast"])
    pkt = body + o + b"\xff"
    return pkt + b"\0" * max(0, 300 - len(pkt))


class DhcpServer:
    def __init__(self, server_ip, mask="255.255.255.0", first=10, last=200, lease=3600, dns=None,
                 port=67, reply=("255.255.255.255", 68), clock=time.time, bind_ip=None, bind_any=False, allow=None):
        """bind_ip: address the sockets use (default: server_ip).  bind_any: listen on every address and answer only
        the devices that allow() lists (a fallback for the case that Windows does not hand broadcasts to a socket
        that is bound to one address)."""
        self.ip, self.mask, self.lease, self.port, self.reply, self.clock = server_ip, mask, lease, port, reply, clock
        self.bind_ip, self.bind_any, self.allow = bind_ip or server_ip, bind_any, allow
        self.tx = None                     # the socket the answers are sent from
        self.dns = dns or server_ip
        base = server_ip.rsplit(".", 1)[0]
        self.pool = ["%s.%d" % (base, n) for n in range(first, last + 1)]
        self.broadcast = base + ".255"
        self.leases = {}                   # mac bytes -> (ip, expires): devices that confirmed their address
        self.offers = {}                   # mac bytes -> (ip, expires): addresses offered and held for a minute
        self.bad = set()                   # addresses a device refused (already in use)
        self.sock = None
        self.running = False
        self.err = ""
        self.seen = 0                      # DHCP packets answered (for the report)
        self.lock = threading.Lock()

    # ---- life
    def start(self):
        _fw(["delete", "rule", "name=%s" % RULE])
        _fw(["add", "rule", "name=%s" % RULE, "dir=in", "action=allow", "protocol=UDP", "localport=%d" % self.port,
             "profile=any"])
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind(("0.0.0.0" if self.bind_any else self.bind_ip, self.port))
            s.settimeout(1.0)
            tx = s
            if self.bind_any:              # answers must leave through the hotspot adapter: send from its own address
                tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                tx.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                tx.bind((self.bind_ip, 0))
        except OSError as e:
            self.err = str(e)
            _fw(["delete", "rule", "name=%s" % RULE])
            return False
        self.sock, self.tx, self.running = s, tx, True
        if self.port == 0:
            self.port = s.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()
        return True

    def stop(self):
        self.running = False
        for x in (self.sock, self.tx):
            if x is not None:
                try:
                    x.close()
                except OSError:
                    pass
        self.sock = self.tx = None
        _fw(["delete", "rule", "name=%s" % RULE])

    def _loop(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                out = self.handle(data)
            except Exception:                                   # noqa: BLE001  a bad packet must never stop the server
                out = None
            if out and self.tx is not None:
                pkt, dest = out
                self.seen += 1
                try:
                    self.tx.sendto(pkt, dest)
                except OSError:
                    pass

    # ---- addresses
    def lease_count(self):
        now = self.clock()
        with self.lock:
            return sum(1 for ip, exp in self.leases.values() if exp > now)

    def _free(self, ip, mac):
        """Can this device have this address (nobody else holds it, it belongs to the pool, nobody refused it)."""
        now = self.clock()
        for table in (self.leases, self.offers):
            for m, (i, exp) in table.items():
                if i == ip and m != mac and exp > now:
                    return False
        return ip in self.pool and ip not in self.bad

    def _pick(self, mac, wanted):
        """The address for this device: the one it had, the one it asks for, or the first free one."""
        for table in (self.leases, self.offers):
            old = table.get(mac)
            if old and old[1] > self.clock() and self._free(old[0], mac):
                return old[0]
        if wanted and self._free(wanted, mac):
            return wanted
        for ip in self.pool:
            if self._free(ip, mac):
                return ip
        return None

    def _fields(self):
        return {"mask": self.mask, "router": self.ip, "dns": self.dns, "lease": self.lease, "broadcast": self.broadcast}

    def _dest(self, req, kind):
        """Where the answer goes: back to a renewing device directly, otherwise to everyone on the hotspot."""
        if kind != NAK and req["ciaddr"] != "0.0.0.0":
            return (req["ciaddr"], self.reply[1])
        return self.reply

    # ---- one packet
    def handle(self, data):
        """-> (reply bytes, destination) or None."""
        req = parse(data)
        if not req or req["op"] != 1 or req["giaddr"] != "0.0.0.0":
            return None
        mt = req["opts"].get(53, b"\0")[0]
        mac = req["mac"]
        if self.allow is not None and mac not in self.allow():     # not a device of the hotspot (e.g. from the home network)
            return None
        wanted = b2ip(req["opts"][50]) if len(req["opts"].get(50, b"")) == 4 else ""
        server_id = b2ip(req["opts"][54]) if len(req["opts"].get(54, b"")) == 4 else ""
        with self.lock:
            if mt == DISCOVER:
                ip = self._pick(mac, wanted)
                if not ip:
                    return None
                self.offers[mac] = (ip, self.clock() + 60)       # held for a minute while the device decides
                return build(OFFER, req, ip, self.ip, self._fields()), self._dest(req, OFFER)
            if mt == REQUEST:
                if server_id and server_id != self.ip:           # the device chose another DHCP server
                    self.offers.pop(mac, None)
                    return None
                want = wanted or (req["ciaddr"] if req["ciaddr"] != "0.0.0.0" else "")
                ip = self._pick(mac, want) if not want else (want if self._free(want, mac) else None)
                if not ip:
                    return build(NAK, req, "0.0.0.0", self.ip, self._fields()), self._dest(req, NAK)
                self.leases[mac] = (ip, self.clock() + self.lease)
                self.offers.pop(mac, None)
                return build(ACK, req, ip, self.ip, self._fields()), self._dest(req, ACK)
            if mt == RELEASE:
                self.leases.pop(mac, None)
                self.offers.pop(mac, None)
                return None
            if mt == DECLINE:
                old = self.leases.pop(mac, None) or self.offers.pop(mac, None)
                if old:
                    self.bad.add(old[0])
                return None
            if mt == INFORM:
                f = self._fields()
                f["lease"] = None
                return build(ACK, req, "0.0.0.0", self.ip, f), self._dest(req, ACK)
        return None
