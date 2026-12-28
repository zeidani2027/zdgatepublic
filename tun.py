"""TUN mode for ZGate (Windows): routes the whole system through the local SOCKS proxy.

How it works
  * tun2socks creates a virtual adapter (through wintun.dll) and forwards everything that enters it
    to the SOCKS port of the Xray core.
  * Two half-default routes (0.0.0.0/1 and 128.0.0.0/1) send all traffic into that adapter.
  * Every VPN server gets a host route through the real gateway, otherwise the tunnel would loop
    into itself.  Server host names are therefore pinned to IP addresses before the core starts.

Everything here needs administrator rights.  The state file lets the next start remove routes that
a crash left behind.
"""
import collections
import copy
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time

from engine import DATA_DIR, IS_WIN, CoreError, app_dir

NAME = "ZGateTun"
GW = "198.18.0.1"
ADDR = "198.18.0.2"
STATE = os.path.join(DATA_DIR, "tun-state.json")
_FLAGS = 0x08000000 if IS_WIN else 0          # CREATE_NO_WINDOW
LOG_LEVEL = "warn"                             # "info" only while sharing is wanted (it lets shared devices be counted)
PREFER_IF = ""                                 # adapter the person picked as internet input (sharing)


class NeedAdmin(CoreError):
    pass


def is_admin():
    if not IS_WIN:
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(extra_args=("--autoconnect",)):
    """Start this program again with a UAC prompt. Returns True if Windows accepted the request."""
    if not IS_WIN:
        return False
    try:
        import ctypes
        if getattr(sys, "frozen", False):
            exe, params = sys.executable, ""
        else:
            exe, params = sys.executable, '"%s" ' % os.path.abspath(sys.argv[0])
        params += " ".join(extra_args)
        return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1) > 32
    except Exception:
        return False


def _find(name):
    for base in (app_dir(), os.path.join(app_dir(), "core")):
        p = os.path.join(base, name)
        if os.path.isfile(p):
            return p
    return None


def tun2socks_path():
    return _find("tun2socks.exe")


def available():
    return bool(IS_WIN and tun2socks_path() and _find("wintun.dll"))


def _run(args, timeout=15):
    try:
        r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                           timeout=timeout, creationflags=_FLAGS)
        return r.returncode, r.stdout.decode("utf-8", "replace")
    except Exception as e:                     # noqa: BLE001
        return 1, str(e)


def _gateway_query(only=""):
    flt = "$_.InterfaceAlias -ne '%s'" % NAME
    if only:
        flt = "$_.InterfaceAlias -eq '%s'" % only.replace("'", "''")
    ps = ("Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Where-Object { %s } | "
          "Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex "
          "-AddressFamily IPv4).InterfaceMetric } | Select-Object -First 1 NextHop,InterfaceAlias | "
          "ConvertTo-Json -Compress" % flt)
    code, out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], 20)
    try:
        d = json.loads(out.strip().splitlines()[-1])
        gw = d["NextHop"]
        if gw and gw != "0.0.0.0":
            return gw, d.get("InterfaceAlias", "")
    except Exception:
        pass
    return None


def default_gateway():
    """(gateway, interface alias) of the best real IPv4 default route (the picked input adapter first)."""
    r = (PREFER_IF and _gateway_query(PREFER_IF)) or _gateway_query()
    if r:
        return r
    raise CoreError("Could not find the default gateway.")


def resolve(host):
    """IPv4 addresses of a server host (an IP literal is returned as is); poisoned answers are skipped."""
    import dnsfast
    return dnsfast.resolve(host)


def pin_outbound(ob):
    """Copy of an outbound whose address is an IP (no DNS lookups inside the tunnel).

    Returns (outbound, [ips]). Host-name based settings (TLS server name, WebSocket Host, ...) are
    set explicitly first so the connection still looks the same to the server or CDN."""
    ob = copy.deepcopy(ob)
    st = ob.setdefault("streamSettings", {})
    settings = ob.get("settings", {})
    node, wg_peer = None, None
    if ob.get("_pin"):                                 # plain VLESS to an IP: the real address is in _pin
        return ob, [ob["_pin"].rpartition(":")[0]]
    if ob.get("_sb"):                                  # sing-box helper: its real server must stay outside the tunnel
        sb = ob["_sb"]
        ips = resolve(sb["server"])
        if not ips:
            raise CoreError("Could not resolve %s" % sb["server"])
        try:
            socket.inet_aton(sb["server"])
        except OSError:
            if sb.get("tls") is not None and not sb["tls"].get("server_name"):
                sb["tls"]["server_name"] = sb["server"]
            sb["server"] = ips[0]
        return ob, ips
    if settings.get("vnext"):
        node = settings["vnext"][0]
    elif settings.get("servers"):
        node = settings["servers"][0]
    elif settings.get("peers"):                        # WireGuard: "host:port" endpoint
        wg_peer = settings["peers"][0]
        h, _, p = wg_peer["endpoint"].rpartition(":")
        node = {"address": h.strip("[]"), "port": p}
    elif settings.get("address"):                      # Hysteria
        node = settings
    if not node:
        raise CoreError("Unsupported outbound.")
    host = node["address"]
    ips = resolve(host)
    if not ips:
        raise CoreError("Could not resolve %s" % host)
    try:
        socket.inet_aton(host)
        return ob, ips                          # already an IP
    except OSError:
        pass
    tls = st.get("tlsSettings")
    if tls is not None and not tls.get("serverName"):
        tls["serverName"] = host
    ws = st.get("wsSettings")
    if ws is not None:
        ws.setdefault("headers", {})
        if not ws["headers"].get("Host"):
            ws["headers"]["Host"] = host
    for key in ("httpupgradeSettings", "xhttpSettings"):
        if key in st and not st[key].get("host"):
            st[key]["host"] = host
    if "grpcSettings" in st and not st["grpcSettings"].get("authority"):
        st["grpcSettings"]["authority"] = host
    if wg_peer is not None:
        wg_peer["endpoint"] = "%s:%s" % (ips[0], node["port"])
    else:
        node["address"] = ips[ob.get("_ip_index", 0) % len(ips)] if ob.get("_ip_index") else ips[0]
    return ob, ips


def t2s_args(name, socks_port, level):
    """tun2socks arguments.  Double dashes: tun2socks 2.6+ (cobra) rejects the single-dash form
    ("unknown shorthand flag") while older builds accept both."""
    return ["--device", "tun://%s" % name, "--proxy", "socks5://127.0.0.1:%d" % socks_port, "--loglevel", level]


def _pe_arch(path):
    """CPU type a .exe / .dll was built for (read from its header)."""
    try:
        with open(path, "rb") as f:
            d = f.read(4096)
        if d[:2] != b"MZ":
            return "NOT a Windows program file (%d bytes)" % os.path.getsize(path)
        off = int.from_bytes(d[0x3c:0x40], "little")
        if d[off:off + 4] != b"PE\0\0":
            return "damaged header"
        m = int.from_bytes(d[off + 4:off + 6], "little")
        return {0x14c: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0xaa64: "ARM64", 0x1c4: "ARM"}.get(m, hex(m))
    except OSError as e:
        return "unreadable: %s" % e


def diagnose():
    """Plain-text report on why TUN mode may not start; it also tries tun2socks for a few seconds."""
    import platform
    import struct
    lines = ["Zdgate TUN report", "windows: %s / %s, program: %d-bit" % (
        platform.platform(), platform.machine(), struct.calcsize("P") * 8), "admin: %s" % is_admin()]
    exe, dll = tun2socks_path(), _find("wintun.dll")
    for label, p in (("tun2socks.exe", exe), ("wintun.dll", dll)):
        if p:
            lines.append("%s: %s | %d bytes | %s" % (label, p, os.path.getsize(p), _pe_arch(p)))
        else:
            lines.append("%s: NOT FOUND (looked next to the program and in its core folder)" % label)
    try:
        import psutil
        old = [n for n in psutil.net_if_addrs() if n.startswith("ZGate")]
        lines.append("adapters named ZGate*: %s" % (", ".join(old) or "none"))
    except Exception:                                           # noqa: BLE001
        old = []
    if not exe or not dll:
        return "\n".join(lines)
    if IS_WIN and not is_admin():
        lines.append("trial: skipped - run Zdgate as administrator")
        return "\n".join(lines)
    name = "ZGateDiag"
    out = collections.deque(maxlen=30)
    try:
        proc = subprocess.Popen([exe] + t2s_args(name, 9, "debug"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, cwd=os.path.dirname(exe), creationflags=_FLAGS)
    except OSError as e:
        lines.append("trial: tun2socks could not even start: %s" % e)
        return "\n".join(lines)
    holder = Tun.__new__(Tun)
    holder.out = out
    threading.Thread(target=Tun._drain, args=(holder, proc), daemon=True).start()
    seen = False
    for _ in range(48):                                         # up to 12 seconds
        if proc.poll() is not None:
            break
        try:
            import psutil
            if name in psutil.net_if_addrs():
                seen = True
                break
        except Exception:                                       # noqa: BLE001
            pass
        time.sleep(0.25)
    code = proc.poll()
    try:
        proc.kill()
    except OSError:
        pass
    time.sleep(0.3)
    lines.append("trial: adapter %s; tun2socks %s" % (
        "APPEARED - TUN itself works" if seen else "did NOT appear",
        ("stopped with exit code %s" % code) if code is not None else "was still running"))
    lines.append("tun2socks output: %s" % (" | ".join(list(out)[-8:])[-700:] or "(nothing)"))
    return "\n".join(lines)


def _route_rows():
    """The IPv4 routing table as a list of split lines (destination, mask, gateway, interface, metric), or None."""
    code, out = _run(["route", "print", "-4"], 10)
    if code != 0 and not out:
        return None
    return [ln.split() for ln in (out or "").splitlines()]


def _route_present(gw, rows=None):
    """Are both half-default routes (0.0.0.0/1 and 128.0.0.0/1) through the tunnel in the routing table?"""
    if rows is None:
        rows = _route_rows() or []
    a = b = False
    for p in rows:
        if len(p) >= 3 and p[2] == gw:
            if p[0] == "0.0.0.0" and p[1] == "128.0.0.0":
                a = True
            if p[0] == "128.0.0.0" and p[1] == "128.0.0.0":
                b = True
    return a and b


def _adapter_exists():
    """Is the ZGate TUN adapter there yet?  (psutil first, netsh as a second opinion)"""
    try:
        import psutil
        if NAME in psutil.net_if_addrs():
            return True
    except Exception:                                           # noqa: BLE001
        pass
    code, _out = _run(["netsh", "interface", "ip", "show", "address", "name=%s" % NAME], 5)
    return code == 0


CONN_RE = re.compile(r"\[(?:TCP|UDP)\]\s+(\d+\.\d+\.\d+\.\d+):\d+\s+<->")


class Tun:
    shared_prefix = ""        # address start of the shared devices (e.g. "192.168.137."): their connections are counted
    shared_seen = 0           # connections of shared devices that entered the tunnel
    shared_last = 0.0         # when the last one did
    conn_total = 0            # every connection that entered the tunnel
    log_level = "warn"        # what tun2socks was started with: counting needs "info"

    def __init__(self, log=lambda m: None):
        self.log = log
        self.proc = None
        self.gw = None
        self.routes = set()          # host routes we added
        self.up_ok = False
        self.out = collections.deque(maxlen=30)      # last lines tun2socks printed

    # ---- state file (crash recovery) ----
    def _save_state(self):
        try:
            with open(STATE, "w", encoding="utf-8") as f:
                json.dump({"routes": sorted(self.routes), "gw": self.gw}, f)
        except OSError:
            pass

    @staticmethod
    def cleanup_stale():
        """Remove routes / processes a previous run left behind (call at start-up)."""
        if not IS_WIN or not is_admin():
            return
        try:
            with open(STATE, "r", encoding="utf-8") as f:
                st = json.load(f)
        except Exception:
            st = {}
        for ip in st.get("routes", []):
            _run(["route", "delete", ip, "mask", "255.255.255.255"])
        if os.path.isfile(STATE):
            _run(["route", "delete", "0.0.0.0", "mask", "128.0.0.0", GW])
            _run(["route", "delete", "128.0.0.0", "mask", "128.0.0.0", GW])
            _run(["taskkill", "/F", "/IM", "tun2socks.exe"])
            try:
                os.remove(STATE)
            except OSError:
                pass

    # ---- bring up / down ----
    def up(self, socks_port, ips):
        exe = tun2socks_path()
        if not exe:
            raise CoreError("tun2socks.exe / wintun.dll not found next to the program.")
        self.gw, _alias = default_gateway()
        self.routes = set()
        self.add_routes(ips)
        env = dict(os.environ)
        self.proc = subprocess.Popen(
            [exe] + t2s_args(NAME, socks_port, LOG_LEVEL), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, cwd=os.path.dirname(exe), env=env, creationflags=_FLAGS)
        self.out.clear()
        self.log_level = LOG_LEVEL
        self.shared_seen, self.shared_last, self.conn_total = 0, 0.0, 0
        threading.Thread(target=self._drain, args=(self.proc,), daemon=True).start()
        ok = False
        for _ in range(120):                                  # up to 30 seconds
            if self.proc.poll() is not None:
                break
            if _adapter_exists():
                ok = True
                break
            time.sleep(0.25)
        if not ok:
            code = self.proc.poll()
            time.sleep(0.3)
            tail = " | ".join(list(self.out)[-6:])[-400:]
            self.down()
            why = ("tun2socks stopped (exit code %s)" % code) if code is not None else "the adapter never appeared"
            raise CoreError("The TUN adapter did not start: %s. %s" % (
                why, ("tun2socks said: " + tail) if tail else
                "tun2socks printed nothing - check that wintun.dll is the 64-bit one and next to tun2socks.exe, "
                "and that antivirus did not block them."))
        try:
            self._configure()
        except Exception:
            self.down()
            raise
        self.up_ok = True
        self._save_state()

    def _retry(self, args, label, tries=10, delay=0.6):
        """Run a netsh / route command until it works: the adapter is listed before Windows can configure it."""
        last = ""
        for _ in range(tries):
            code, out = _run(args, 15)
            if code == 0:
                return True
            last = (out or "").strip()[-140:]
            time.sleep(delay)
        self.out.append("%s failed: %s" % (label, last))
        return False

    def _configure(self):
        """Address, DNS, metric and the two half-default routes - and check that they really exist."""
        for _ in range(60):                                   # netsh must know the adapter first
            if _run(["netsh", "interface", "ip", "show", "address", "name=%s" % NAME], 5)[0] == 0:
                break
            time.sleep(0.25)
        if not self._retry(["netsh", "interface", "ip", "set", "address", "name=%s" % NAME, "source=static",
                            "addr=%s" % ADDR, "mask=255.255.255.0", "gateway=%s" % GW, "gwmetric=1"], "set address"):
            raise CoreError("TUN started but Windows would not give it an address. %s" % self._why())
        self._retry(["netsh", "interface", "ip", "set", "dnsservers", "name=%s" % NAME, "static", "1.1.1.1",
                     "primary", "validate=no"], "set dns")
        self._retry(["netsh", "interface", "ip", "add", "dnsservers", "name=%s" % NAME, "8.8.8.8", "index=2",
                     "validate=no"], "add dns")
        self._retry(["netsh", "interface", "ipv4", "set", "interface", NAME, "metric=1"], "set metric")
        for _ in range(10):
            if _route_present(GW):
                break
            _run(["route", "add", "0.0.0.0", "mask", "128.0.0.0", GW, "metric", "1"])
            _run(["route", "add", "128.0.0.0", "mask", "128.0.0.0", GW, "metric", "1"])
            time.sleep(0.5)
        if not _route_present(GW):
            raise CoreError("TUN started but its routes were not added, so no traffic would use it. %s" % self._why())

    def fix_routes(self):
        """Put back what Windows or a changed network removed: the two half-default routes through the tunnel and the
        host routes of the VPN servers (they must keep using the real gateway).  True when something was repaired."""
        if not self.up_ok:
            return False
        changed = self.fix_server_routes()
        if not _route_present(GW):
            for _ in range(3):
                _run(["route", "add", "0.0.0.0", "mask", "128.0.0.0", GW, "metric", "1"])
                _run(["route", "add", "128.0.0.0", "mask", "128.0.0.0", GW, "metric", "1"])
                if _route_present(GW):
                    break
                time.sleep(0.4)
            changed = True
        return changed

    def fix_server_routes(self):
        """The VPN server's host route points at the real gateway.  When Wi-Fi reconnects (a hotspot starting does that)
        the gateway or the interface can change and that route goes stale: the VPN's own traffic then loops into the
        tunnel and the whole internet stops.  Re-detect the gateway and re-add the routes.  True when repaired."""
        if not (self.up_ok and self.routes and self.gw):
            return False
        rows = _route_rows()
        if rows is None:
            return False
        have_default = any(len(p) >= 3 and p[0] == "0.0.0.0" and p[1] == "0.0.0.0" and p[2] == self.gw for p in rows)
        missing = [ip for ip in self.routes
                   if not any(len(p) >= 3 and p[0] == ip and p[1] == "255.255.255.255" and p[2] == self.gw for p in rows)]
        if have_default and not missing:
            return False
        try:
            gw, _alias = default_gateway()                    # the real default route now (never the tunnel's)
        except CoreError:
            return False                                       # no real network right now: try again at the next look
        if gw != self.gw:
            self.log("tun: the gateway changed %s -> %s, the server routes are renewed" % (self.gw, gw))
        self.gw = gw
        for ip in list(self.routes):
            _run(["route", "delete", ip, "mask", "255.255.255.255"])
            _run(["route", "add", ip, "mask", "255.255.255.255", gw, "metric", "3"])
        self._save_state()
        return True

    def _why(self):
        tail = " | ".join(list(self.out)[-4:])[-300:]
        return ("Details: " + tail) if tail else "Run Zdgate as administrator."

    def _drain(self, proc):
        """Collect what tun2socks prints, so a failure can be explained."""
        try:
            for raw in iter(proc.stdout.readline, b""):
                line = raw.decode("utf-8", "replace").strip()
                if not line:
                    continue
                m = CONN_RE.search(line)
                if m:                                           # a connection entered the tunnel: only count it
                    self.conn_total += 1
                    if self.shared_prefix and m.group(1).startswith(self.shared_prefix):
                        self.shared_seen += 1
                        self.shared_last = time.time()
                    continue
                self.out.append(line)
        except Exception:                                       # noqa: BLE001
            pass

    def add_routes(self, ips):
        """Keep VPN servers outside the tunnel (host route through the real gateway)."""
        if not self.gw:
            return
        for ip in ips:
            if ip not in self.routes:
                _run(["route", "add", ip, "mask", "255.255.255.255", self.gw, "metric", "3"])
                self.routes.add(ip)
        self._save_state()

    def down(self):
        if self.up_ok:
            _run(["route", "delete", "0.0.0.0", "mask", "128.0.0.0", GW])
            _run(["route", "delete", "128.0.0.0", "mask", "128.0.0.0", GW])
        for ip in list(self.routes):
            _run(["route", "delete", ip, "mask", "255.255.255.255"])
        self.routes.clear()
        if self.proc is not None:
            try:
                if self.proc.poll() is None:
                    self.proc.kill()
            except OSError:
                pass
            self.proc = None
        self.up_ok = False
        try:
            os.remove(STATE)
        except OSError:
            pass


def repair_network():
    """Panic button: remove any ZGate route, adapter process and proxy setting."""
    if not IS_WIN:
        return
    try:
        import sharing
        sharing.stop_all_sharing()
    except Exception:
        pass
    Tun.cleanup_stale()
    _run(["route", "delete", "0.0.0.0", "mask", "128.0.0.0", GW])
    _run(["route", "delete", "128.0.0.0", "mask", "128.0.0.0", GW])
    _run(["taskkill", "/F", "/IM", "tun2socks.exe"])
    try:
        from engine import set_system_proxy
        set_system_proxy(False)
    except Exception:
        pass
