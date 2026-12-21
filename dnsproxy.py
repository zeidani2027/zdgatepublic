"""A small DNS helper for the devices that use the shared connection.

Devices on the hotspot ask the PC for names (the PC's hotspot address is handed out as their DNS server).
The Windows helper would ask the provider's DNS, whose answers for blocked sites are fake.  This one forwards
every question through the VPN core (SOCKS5 UDP) to a public resolver, so blocked sites resolve correctly.
"""
import socket
import subprocess
import threading
import time

from engine import IS_WIN

_FLAGS = 0x08000000 if IS_WIN else 0
RULE = "Zdgate Share DNS"


def _fw(args):
    if not IS_WIN:
        return
    try:
        subprocess.run(["netsh", "advfirewall", "firewall"] + args, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=15, creationflags=_FLAGS)
    except Exception:                                           # noqa: BLE001
        pass


class DnsProxy:
    def __init__(self, bind_ip, socks_port, upstream="1.1.1.1", port=53):
        self.ip, self.socks_port, self.upstream, self.port = bind_ip, socks_port, upstream, port
        self.sock = None
        self.err = ""
        self.running = False
        self.cache = {}                  # question -> (expires, reply)

    # ---- life
    def start(self):
        _fw(["delete", "rule", "name=%s" % RULE])
        _fw(["add", "rule", "name=%s" % RULE, "dir=in", "action=allow", "protocol=UDP", "localport=%d" % self.port,
             "localip=%s" % self.ip, "profile=any"])
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((self.ip, self.port))
            s.settimeout(1.0)
        except OSError as e:
            self.err = str(e)
            _fw(["delete", "rule", "name=%s" % RULE])
            return False
        self.sock, self.running = s, True
        threading.Thread(target=self._loop, daemon=True).start()
        return True

    def stop(self):
        self.running = False
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        _fw(["delete", "rule", "name=%s" % RULE])

    # ---- work
    def _loop(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            if len(data) >= 12:
                threading.Thread(target=self._handle, args=(data, addr), daemon=True).start()

    def _handle(self, data, addr):
        key = data[2:]
        hit = self.cache.get(key)
        if hit and hit[0] > time.time():
            reply = data[:2] + hit[1][2:]
        else:
            reply = self._ask(data)
            if reply and len(reply) > 12 and (reply[3] & 0x0F) == 0 and (reply[6] or reply[7]):
                if len(self.cache) > 2000:
                    self.cache.clear()
                self.cache[key] = (time.time() + 120, reply)
        if reply and self.sock is not None:
            try:
                self.sock.sendto(reply, addr)
            except OSError:
                pass

    def _ask(self, data, timeout=4.0):
        """One question through the core: SOCKS5 UDP ASSOCIATE, send, wait for the answer."""
        ctl = u = None
        try:
            ctl = socket.create_connection(("127.0.0.1", self.socks_port), timeout=timeout)
            ctl.sendall(b"\x05\x01\x00")
            if ctl.recv(2) != b"\x05\x00":
                return None
            ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            rep = ctl.recv(10)
            if len(rep) < 10 or rep[1] != 0:
                return None
            bport = int.from_bytes(rep[8:10], "big")
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.settimeout(timeout)
            u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(self.upstream) + (53).to_bytes(2, "big") + data,
                     ("127.0.0.1", bport))
            reply, _ = u.recvfrom(4096)
            return reply[10:] if len(reply) > 10 else None
        except OSError:
            return None
        finally:
            for x in (u, ctl):
                if x is not None:
                    try:
                        x.close()
                    except OSError:
                        pass


class TcpRelay:
    """Makes the VPN core's local proxy reachable on the hotspot address.

    A shared device can then be given a manual proxy (hotspot address + this port).  That path does not depend on
    how Windows routes the shared traffic, so it always goes through the VPN."""
    NAME = "Zdgate Share Proxy"

    def __init__(self, bind_ip, port, target_port):
        self.ip, self.port, self.target = bind_ip, port, target_port
        self.srv = None
        self.err = ""
        self.running = False

    def start(self):
        _fw(["delete", "rule", "name=%s" % self.NAME])
        _fw(["add", "rule", "name=%s" % self.NAME, "dir=in", "action=allow", "protocol=TCP",
             "localport=%d" % self.port, "localip=%s" % self.ip, "profile=any"])
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind((self.ip, self.port))
            s.listen(64)
            s.settimeout(1.0)
        except OSError as e:
            self.err = str(e)
            _fw(["delete", "rule", "name=%s" % self.NAME])
            return False
        self.srv, self.running = s, True
        if self.port == 0:
            self.port = s.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()
        return True

    def stop(self):
        self.running = False
        if self.srv is not None:
            try:
                self.srv.close()
            except OSError:
                pass
            self.srv = None
        _fw(["delete", "rule", "name=%s" % self.NAME])

    def _accept(self):
        while self.running:
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            u = socket.create_connection(("127.0.0.1", self.target), timeout=10)
        except OSError:
            c.close()
            return
        c.settimeout(None)
        u.settimeout(None)
        threading.Thread(target=self._pump, args=(c, u), daemon=True).start()
        self._pump(u, c)

    @staticmethod
    def _pump(a, b):
        try:
            while True:
                data = a.recv(16384)
                if not data:
                    break
                b.sendall(data)
        except OSError:
            pass
        finally:
            for x in (a, b):
                try:
                    x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    x.close()
                except OSError:
                    pass
