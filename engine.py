"""Xray core control, config generation, latency tests and Windows system proxy."""
import collections
import json
import os
import shutil
import errno
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import sbcore
from concurrent.futures import ThreadPoolExecutor

APP_NAME = "ZGate"
DATA_DIR = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), APP_NAME)
os.makedirs(DATA_DIR, exist_ok=True)


def _migrate_old_data():
    """The app used to be called ZVPN: carry its servers and settings over once."""
    old = os.path.join(os.path.dirname(DATA_DIR), "ZVPN", "zvpn.json")
    new = os.path.join(DATA_DIR, "zvpn.json")
    if os.path.isfile(old) and not os.path.isfile(new):
        try:
            shutil.copyfile(old, new)
        except OSError:
            pass


_migrate_old_data()
TEST_URL = "http://cp.cloudflare.com/generate_204"
IS_WIN = sys.platform == "win32"


class CoreError(Exception):
    pass


def app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def find_xray():
    override = os.environ.get("ZGATE_XRAY")
    if override and os.path.isfile(override):
        return override
    name = "xray.exe" if IS_WIN else "xray"
    for base in (app_dir(), os.path.join(app_dir(), "core")):
        p = os.path.join(base, name)
        if os.path.isfile(p):
            return p
    return shutil.which("xray")


def free_ports(n):
    socks, ports = [], []
    for _ in range(n):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        socks.append(s)
        ports.append(s.getsockname()[1])
    for s in socks:
        s.close()
    return ports


FRAGMENT = {"packets": "tlshello", "length": "100-200", "interval": "10-20"}


def expand(ob, tag):
    """Outbound(s) for `tag`.  Private keys: "_frag" (True or a fragment profile) adds a TLS-fragment helper outbound,
    "_pin" a helper that sends the connection to the real IP, "_via" (another server's outbound) makes the connection to
    this server go through that server."""
    ob = dict(ob)
    via = ob.pop("_via", None)
    ob.pop("_ip_index", None)
    out = _expand_one(ob, tag)
    if via:
        vtag = "via-" + tag
        last = out[-1]                                  # the outermost dialer: the helper when there is one
        ss = dict(last.get("streamSettings") or {})
        ss["sockopt"] = dict(ss.get("sockopt") or {}, dialerProxy=vtag)
        last["streamSettings"] = ss
        out = out + _expand_one(dict(via), vtag)
    return out


def _expand_one(ob, tag):
    frag = ob.pop("_frag", False)
    pin = ob.pop("_pin", None)
    ob["tag"] = tag
    if pin and not frag:
        # the outbound carries a made-up domain name; a helper "freedom" outbound sends the connection to the
        # real IP (Xray refuses plain VLESS to a public IP address, but accepts a domain)
        ptag = "pin-" + tag
        ss = dict(ob.get("streamSettings") or {})
        ss["sockopt"] = dict(ss.get("sockopt") or {}, dialerProxy=ptag)
        ob["streamSettings"] = ss
        return [ob, {"protocol": "freedom", "tag": ptag, "settings": {"redirect": pin}}]
    ss = dict(ob.get("streamSettings") or {})
    ss.pop("_insecure", None)
    if ss.get("tlsSettings"):
        ss["tlsSettings"] = {k: v for k, v in ss["tlsSettings"].items() if k != "allowInsecure"}
    if ss:
        ob["streamSettings"] = ss
    if not frag:
        return [ob]
    ftag = "frag-" + tag
    ss["sockopt"] = dict(ss.get("sockopt") or {}, dialerProxy=ftag)
    ob["streamSettings"] = ss
    profile = dict(frag) if isinstance(frag, dict) else dict(FRAGMENT)
    return [ob, {"protocol": "freedom", "tag": ftag, "settings": {"fragment": profile}}]


def build_run_config(outbound, socks_port, http_port, bypass_ir=True, api_port=None):
    outbound = sbcore.resolve_one(outbound)
    rules = [{"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"}]
    if bypass_ir:
        rules += [{"type": "field", "domain": ["regexp:.*\\.ir$"], "outboundTag": "direct"},
                  {"type": "field", "ip": ["geoip:ir"], "outboundTag": "direct"}]
    if api_port:
        # "Hot swap" mode: traffic goes through a balancer whose target the app overrides through the
        # local API, so the active server can change instantly without restarting the core.
        rules.insert(0, {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"})
        rules.append({"type": "field", "network": "tcp,udp", "balancerTag": "pilot"})
        cfg = {
            "log": {"loglevel": "warning"},
            "api": {"tag": "api", "services": ["RoutingService", "HandlerService", "StatsService"]},
            "stats": {},
            "policy": {"system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}},
            "inbounds": [
                {"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                 "settings": {"udp": True, "auth": "noauth"}},
                {"tag": "http-in", "listen": "127.0.0.1", "port": http_port, "protocol": "http",
                 "settings": {}},
                {"tag": "api-in", "listen": "127.0.0.1", "port": api_port, "protocol": "dokodemo-door",
                 "settings": {"address": "127.0.0.1"}},
            ],
            "outbounds": expand(outbound, "srv-0") + [{"protocol": "freedom", "tag": "direct"},
                                                     {"protocol": "blackhole", "tag": "block"}],
            "routing": {"domainStrategy": "AsIs", "rules": rules,
                        "balancers": [{"tag": "pilot", "selector": ["srv-"]}]},
        }
        return cfg
    rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "proxy"})
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
             "settings": {"udp": True, "auth": "noauth"}},
            {"tag": "http-in", "listen": "127.0.0.1", "port": http_port, "protocol": "http",
             "settings": {}},
        ],
        "outbounds": expand(outbound, "proxy") + [{"protocol": "freedom", "tag": "direct"},
                                                  {"protocol": "blackhole", "tag": "block"}],
        # AsIs: never resolve domains locally (local DNS may be poisoned).
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


LAST_API_ERROR = ""


def _api(port, *args, timeout=5):
    global LAST_API_ERROR
    xray = find_xray()
    if not xray:
        return False
    flags = 0x08000000 if IS_WIN else 0
    try:
        r = subprocess.run([xray, "api"] + list(args[:1]) + ["-s", "127.0.0.1:%d" % port, "-t", str(timeout)]
                           + list(args[1:]), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           stdin=subprocess.DEVNULL, timeout=timeout + 3, creationflags=flags,
                           cwd=os.path.dirname(xray))
        if r.returncode != 0:
            LAST_API_ERROR = " ".join((r.stdout or b"").decode("utf-8", "replace").split())[-300:]
        return r.returncode == 0
    except Exception as e:                                      # noqa: BLE001
        LAST_API_ERROR = repr(e)
        return False


def api_stats(port):
    """Bytes that went through the VPN servers: (downloaded, uploaded) since the core started, or None."""
    xray = find_xray()
    if not xray:
        return None
    flags = 0x08000000 if IS_WIN else 0
    try:
        r = subprocess.run([xray, "api", "statsquery", "-s", "127.0.0.1:%d" % port, "-t", "3",
                            "-pattern", "outbound>>>srv-"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           stdin=subprocess.DEVNULL, timeout=6, creationflags=flags, cwd=os.path.dirname(xray))
        if r.returncode != 0:
            return None
        data = json.loads(r.stdout.decode("utf-8", "replace") or "{}")
    except Exception:
        return None
    down = up = 0
    for st in data.get("stat", []):
        name, val = st.get("name", ""), int(st.get("value", 0) or 0)
        if name.endswith(">>>traffic>>>downlink"):
            down += val
        elif name.endswith(">>>traffic>>>uplink"):
            up += val
    return down, up


def api_override(port, tag):
    """Point the 'pilot' balancer at outbound `tag` (instant, no restart)."""
    return _api(port, "bo", "-b", "pilot", tag)


def api_add_outbound(port, tag, outbound):
    outbound = sbcore.resolve_one(outbound)
    path = os.path.join(DATA_DIR, "ob-%s.json" % tag)
    xray = find_xray()
    obs = expand(outbound, tag)
    if xray:
        obs = [adapt_outbound(xray, o) if isinstance(o, dict) else o for o in obs]
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"outbounds": obs}, f)
    try:
        return _api(port, "ado", path)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def api_remove_outbound(port, tag):
    ok = _api(port, "rmo", tag)
    _api(port, "rmo", "frag-" + tag)             # helper outbound of a fragmented server (if any)
    _api(port, "rmo", "pin-" + tag)              # helper outbound of an IP-pinned server (if any)
    return ok


def build_test_config(outbounds, ports):
    outbounds = sbcore.resolve_many(outbounds)
    inbounds, obs, rules = [], [], []
    for i, (ob, port) in enumerate(zip(outbounds, ports)):
        inbounds.append({"tag": "in%d" % i, "listen": "127.0.0.1", "port": port,
                         "protocol": "http", "settings": {}})
        obs.extend(expand(ob, "out%d" % i))
        rules.append({"type": "field", "inboundTag": ["in%d" % i], "outboundTag": "out%d" % i})
    return {"log": {"loglevel": "none"}, "inbounds": inbounds, "outbounds": obs,
            "routing": {"domainStrategy": "AsIs", "rules": rules}}


def _wait_port(port, proc, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.1)
    return False


# ---------------------------------------------------------------- outbound settings format of the installed core
# Newer Xray cores removed "settings.vnext" for VLESS (and may for VMess) in favour of flat settings:
#   {"address", "port", "id", "encryption", "flow", "level"}.  Zdgate keeps vnext internally and converts when the core
# is started or an outbound is added, once it has asked THIS core which form it accepts.
_FLAT_CACHE = {}
_FLAT_PROBES = {
    "vless": {"protocol": "vless", "settings": {"vnext": [{"address": "127.0.0.1", "port": 1, "users": [
        {"id": "00000000-0000-0000-0000-000000000001", "encryption": "none"}]}]}},
    "vmess": {"protocol": "vmess", "settings": {"vnext": [{"address": "127.0.0.1", "port": 1, "users": [
        {"id": "00000000-0000-0000-0000-000000000001", "security": "auto"}]}]}},
    "trojan": {"protocol": "trojan", "settings": {"servers": [{"address": "127.0.0.1", "port": 1, "password": "x"}]}},
    "shadowsocks": {"protocol": "shadowsocks", "settings": {"servers": [
        {"address": "127.0.0.1", "port": 1, "method": "aes-128-gcm", "password": "x"}]}},
    "socks": {"protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1}]}},
}


def to_flat(ob):
    """An outbound in the old vnext/users form -> the flat form.  Anything else is returned unchanged."""
    st = ob.get("settings") or {}
    proto = ob.get("protocol")
    key = "vnext" if proto in ("vless", "vmess") else "servers" if proto in ("trojan", "shadowsocks", "socks") else None
    if not key or not st.get(key):
        return ob
    node = dict(st[key][0])
    users = node.pop("users", None)
    user = dict((users or [{}])[0])
    flat = {k: v for k, v in st.items() if k != key}
    if proto == "vmess" and not user.get("alterId"):
        user.pop("alterId", None)
    flat.update(node)
    flat.update(user)
    out = dict(ob)
    out["settings"] = flat
    return out


def _core_env(xray):
    return dict(os.environ, XRAY_LOCATION_ASSET=os.path.dirname(xray))


def _flat_by_version(xray):
    try:
        out = subprocess.run([xray, "version"], capture_output=True, timeout=8, stdin=subprocess.DEVNULL,
                             cwd=os.path.dirname(xray), env=_core_env(xray),
                             creationflags=0x08000000 if IS_WIN else 0).stdout.decode("utf-8", "replace")
        import re
        m = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
        return bool(m) and tuple(int(x) for x in m.groups()) >= (26, 12, 0)
    except Exception:                                                   # noqa: BLE001
        return False


def _probe_flat(xray, proto):
    """True when this core refuses the vnext form of `proto` (it asks the core: `xray run -test`)."""
    cfg = {"log": {"loglevel": "none"},
           "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": 10999, "settings": {}}],
           "outbounds": [_FLAT_PROBES[proto]]}
    path = os.path.join(DATA_DIR, "probe-%s.json" % proto)
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        r = subprocess.run([xray, "run", "-test", "-c", path], capture_output=True, timeout=15, stdin=subprocess.DEVNULL,
                           cwd=os.path.dirname(xray), env=_core_env(xray), creationflags=0x08000000 if IS_WIN else 0)
        out = (r.stdout + r.stderr).decode("utf-8", "replace").lower()
    except Exception:                                                   # noqa: BLE001
        return _flat_by_version(xray)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    if r.returncode != 0 and ("vnext" in out or "settings.servers" in out) and ("removed" in out or "migrated" in out or "flat" in out):
        return True
    if r.returncode == 0:
        return False
    return _flat_by_version(xray)


def core_wants_flat(xray):
    """{'vless': bool, 'vmess': bool}: does the installed core need the flat form?  Asked once per core file."""
    try:
        st = os.stat(xray)
        key = (xray, st.st_mtime, st.st_size)
    except OSError:
        key = (xray, 0, 0)
    hit = _FLAT_CACHE.get(key)
    if hit is None:
        hit = {proto: _probe_flat(xray, proto) for proto in _FLAT_PROBES}
        _FLAT_CACHE.clear()
        _FLAT_CACHE[key] = hit
    return hit


def adapt_outbound(xray, ob):
    want = core_wants_flat(xray)
    if want.get(ob.get("protocol")):
        return to_flat(ob)
    return ob


def adapt_config(xray, cfg):
    obs = cfg.get("outbounds") or []
    if not any((o.get("settings") or {}).get("vnext") or (o.get("settings") or {}).get("servers") for o in obs if isinstance(o, dict)):
        return cfg
    new = dict(cfg)
    new["outbounds"] = [adapt_outbound(xray, o) if isinstance(o, dict) else o for o in obs]
    return new


def _spawn(xray, cfg, tag):
    cfg = adapt_config(xray, cfg)
    path = os.path.join(DATA_DIR, "run-%s.json" % tag)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    env = dict(os.environ, XRAY_LOCATION_ASSET=os.path.dirname(xray))
    flags = 0x08000000 if IS_WIN else 0  # CREATE_NO_WINDOW
    proc = subprocess.Popen([xray, "run", "-c", path], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                            cwd=os.path.dirname(xray), env=env, creationflags=flags)
    return proc, path


class Core:
    def __init__(self, log):
        self.proc = None
        self.log = log

    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def start(self, cfg, wait_port):
        xray = find_xray()
        if not xray:
            raise CoreError("Xray core not found. Put xray.exe next to ZGate.exe "
                            "(or in a 'core' folder).")
        self._kill()
        proc, path = _spawn(xray, cfg, "main")
        self.proc = proc
        tail = collections.deque(maxlen=6)

        def reader():
            for line in proc.stdout:
                text = line.decode("utf-8", "replace").rstrip()
                if text:
                    tail.append(text)
                    self.log(text)

        threading.Thread(target=reader, daemon=True).start()
        ok = _wait_port(wait_port, proc)
        try:
            os.remove(path)  # config holds credentials; the core already loaded it
        except OSError:
            pass
        if not ok:
            self.stop()
            raise CoreError("Core failed to start: " + (" | ".join(tail) or "no output"))

    def _kill(self):
        p, self.proc = self.proc, None
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(3)
            except subprocess.TimeoutExpired:
                p.kill()

    def stop(self):
        self._kill()
        sbcore.stop_all()


def http_ping_why(port, timeout=6):
    """(ms, reason) of one request through a local HTTP proxy; ms is None on failure.

    reason: ok | timeout | reset (the core closed the request: upstream refused or dropped it) | http | other
    """
    proxy = "http://127.0.0.1:%d" % port
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    t = time.time()
    try:
        with opener.open(TEST_URL, timeout=timeout) as r:
            r.read(1)
        return int((time.time() - t) * 1000), "ok"
    except urllib.error.HTTPError:
        return None, "http"
    except Exception as e:                                      # noqa: BLE001
        txt = (str(e) + " " + type(e).__name__).lower()
        if "timed out" in txt or "timeout" in txt:
            return None, "timeout"
        if any(k in txt for k in ("remote", "reset", "closed", "eof", "broken", "aborted")):
            return None, "reset"
        return None, "other"


LOG_NOISE = ("failed to read http request", "connection ends", "dialing to tcp", "is dialing", "dialing tcp")


def ping_debug(ob, timeout=8):
    """One server through a core of its own with the core's debug log on: (ms | None, reason, log lines).
    The log says what really failed (handshake, certificate, timeout, refused, DNS ...)."""
    xray = find_xray()
    if not xray:
        raise CoreError("Xray core not found")
    port = free_ports(1)[0]
    cfg = build_test_config([ob], [port])
    cfg["log"] = {"loglevel": "debug"}
    proc, path = _spawn(xray, cfg, "dbg")
    lines = []

    def reader():
        try:
            for raw in proc.stdout:
                t = raw.decode("utf-8", "replace").rstrip()
                if t:
                    lines.append(t)
        except Exception:                                               # noqa: BLE001
            pass
    threading.Thread(target=reader, daemon=True).start()
    try:
        if not _wait_port(port, proc):
            raise CoreError("the core did not start: " + " | ".join(lines[-4:])[:300])
        ms, why = http_ping_why(port, timeout)
        if ms is None:                                                  # the core logs the reason after the dial gives up
            end = time.time() + 4.0
            while time.time() < end and not any(
                    any(k in ln.lower() for k in ("failed to", "refused", "reset", "deadline", "handshake", "no such host",
                                                  "reality", "certificate", "i/o timeout", "dial tcp"))
                    and not any(n in ln.lower() for n in LOG_NOISE)
                    for ln in list(lines)[-40:]):
                time.sleep(0.25)
        time.sleep(0.3)
        return ms, why, list(lines)
    finally:
        try:
            if proc.poll() is None:
                proc.kill()
        except OSError:
            pass
        try:
            os.remove(path)                                             # the file holds credentials
        except OSError:
            pass


def http_ping(port, timeout=6):
    """Latency in ms of one request through a local HTTP proxy, or None."""
    return http_ping_why(port, timeout)[0]


_E_NO_ROUTE = {getattr(errno, n) for n in ("ENETUNREACH", "EHOSTUNREACH", "ENETDOWN") if hasattr(errno, n)} | {10051, 10065, 10050}
_E_TIMEOUT = {getattr(errno, "ETIMEDOUT", 110), 10060}
_E_REFUSED = {getattr(errno, "ECONNREFUSED", 111), 10061}
_E_RESET = {getattr(errno, n) for n in ("ECONNRESET", "ECONNABORTED") if hasattr(errno, n)} | {10053, 10054}
# how far a probe got: a higher rank is more informative when several addresses give different answers
_RANK = {"tls": 5, "closed": 4, "reset": 3, "tcp_timeout": 2, "no_route": 1}


def _connect_reason(e):
    """Why a TCP connect failed, from the error number first (Windows texts are not 'timed out')."""
    if isinstance(e, socket.timeout):
        return "tcp_timeout"
    for code in (getattr(e, "winerror", None), getattr(e, "errno", None)):
        if code in _E_REFUSED:
            return "closed"
        if code in _E_TIMEOUT:
            return "tcp_timeout"
        if code in _E_NO_ROUTE:
            return "no_route"
        if code in _E_RESET:
            return "reset"
    if isinstance(e, ConnectionRefusedError):
        return "closed"
    if isinstance(e, ConnectionResetError):
        return "reset"
    txt = str(e).lower()
    if "unreachable" in txt or "no route" in txt:
        return "no_route"
    if "timed out" in txt or "did not properly respond" in txt or "failed to respond" in txt:
        return "tcp_timeout"
    return "tcp_timeout"                                        # unknown connect failure: nothing answered


def _probe_ip(ip, port, sni, tls, timeout):
    import ssl
    try:
        s = socket.create_connection((ip, int(port)), timeout=timeout)
    except OSError as e:
        return _connect_reason(e)
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s.settimeout(timeout)
            with ctx.wrap_socket(s, server_hostname=sni or None):
                pass
        return "open"
    except Exception:                                           # noqa: BLE001
        return "tls"
    finally:
        try:
            s.close()
        except OSError:
            pass


def diagnose(host, port, sni=None, tls=False, timeout=5):
    """Direct (no proxy) check of a server: returns a reason key.

    dns | closed (port refuses) | tcp_timeout | no_route (network unreachable) | reset | tls (handshake fails)
    | open (port and TLS answer).  Every address of the name is tried (up to 3), not only the first one.
    Note: this probe has Python's TLS fingerprint, not the core's, so 'tls' is a hint, not proof.
    """
    try:
        import dnsfast
        ips = dnsfast.resolve(host)
    except Exception:                                           # noqa: BLE001
        ips = []
    if not ips:
        return "dns"
    best = None
    deadline = time.time() + timeout * 1.5
    for ip in ips[:3]:
        left = deadline - time.time()
        if best is not None and left < 1:
            break
        r = _probe_ip(ip, port, sni or (None if _is_ip(host) else host), tls, max(1.0, min(timeout, left)))
        if r == "open":
            return "open"
        if best is None or _RANK.get(r, 0) > _RANK.get(best, 0):
            best = r
    return best or "tcp_timeout"


def _is_ip(host):
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


SPEED_URL = "http://speed.cloudflare.com/__down?bytes=%d"
SPEED_BYTES = 250_000


def http_speed(port, nbytes=SPEED_BYTES, timeout=8, url=None):
    """Download speed in KB/s of one request through a local HTTP proxy, or None."""
    proxy = "http://127.0.0.1:%d" % port
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    target = (url or SPEED_URL) % nbytes if "%d" in (url or SPEED_URL) else (url or SPEED_URL)
    try:
        with opener.open(target, timeout=timeout) as r:
            first = r.read(1)
            if not first:
                return None
            t0, got = time.time(), 1
            while got < nbytes:
                chunk = r.read(32768)
                if not chunk:
                    break
                got += len(chunk)
            dt = max(time.time() - t0, 0.001)
            if got < nbytes * 0.5:
                return None
            return got / 1024.0 / dt
    except Exception:
        return None


def speed_many(outbounds, cb, nbytes=SPEED_BYTES, timeout=8, cancel=None, url=None):
    """Throughput test for a few servers (each in its own probe, a couple at a time). cb(i, KBps|None)."""
    if not outbounds:
        return
    xray = find_xray()
    if not xray:
        raise CoreError("Xray core not found.")
    ports = free_ports(len(outbounds))
    batch = sbcore.begin_batch()
    try:
        proc, path = _spawn(xray, build_test_config(outbounds, ports), "s%d" % ports[0])
    except CoreError:
        sbcore.end_batch(batch)
        for i in range(len(outbounds)):
            cb(i, None)
        return
    try:
        if not (_wait_port(ports[0], proc) and _wait_port(ports[-1], proc)):
            for i in range(len(outbounds)):
                cb(i, None)
            return

        def one(i):
            if cancel is not None and cancel.is_set():
                return
            cb(i, http_speed(ports[i], nbytes, timeout, url))
        with ThreadPoolExecutor(max_workers=2) as ex:
            list(ex.map(one, range(len(outbounds))))
    finally:
        sbcore.end_batch(batch)
        if proc.poll() is None:
            proc.kill()
        try:
            os.remove(path)
        except OSError:
            pass


def warm_core():
    """Run the core once so the first real connection does not pay for disk cache / antivirus scan."""
    xray = find_xray()
    if not xray:
        return False
    try:
        subprocess.run([xray, "version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       stdin=subprocess.DEVNULL, timeout=20, cwd=os.path.dirname(xray),
                       creationflags=0x08000000 if IS_WIN else 0)
        return True
    except Exception:
        return False


def ping_servers(outbounds, timeout=6, workers=16):
    """Test many outbounds at once using a single temporary core. Returns list of ms/None."""
    if not outbounds:
        return []
    xray = find_xray()
    if not xray:
        raise CoreError("Xray core not found.")
    ports = free_ports(len(outbounds))
    proc, path = _spawn(xray, build_test_config(outbounds, ports), "test%d" % ports[0])
    try:
        if not _wait_port(ports[0], proc):
            raise CoreError("Test core failed to start.")
        try:
            os.remove(path)
        except OSError:
            pass
        with ThreadPoolExecutor(max_workers=workers) as ex:
            return list(ex.map(lambda p: http_ping(p, timeout), ports))
    finally:
        if proc.poll() is None:
            proc.kill()


def core_reason(text):
    """The useful end of an Xray start-up error: no paths, the innermost cause first."""
    import re
    text = " ".join((text or "").split())
    text = re.sub(r"\[[^\]]*\.json\]", "", text)
    if "Failed to start:" in text:
        text = text.split("Failed to start:")[-1]
    parts = [p.strip(" :") for p in text.split(" > ") if p.strip(" :")]
    return " > ".join(parts[-2:])[-260:] if parts else text[-260:]


def ping_many(outbounds, cb, timeout=4, chunk=70, cores=4, workers=40, cancel=None, why_cb=None):
    """Fast mass test for hundreds of servers.

    The list is split into chunks; each chunk runs in its own temporary core and several cores
    run side by side, with many probes in flight at once. cb(i, ms_or_None) is called from worker
    threads as every single result arrives, so the UI can fill in live.
    """
    if not outbounds:
        return
    xray = find_xray()
    if not xray:
        raise CoreError("Xray core not found.")
    parts = [(i, outbounds[i:i + chunk]) for i in range(0, len(outbounds), chunk)]

    def run(part):
        start, obs = part
        if cancel is not None and cancel.is_set():
            return
        ports = free_ports(len(obs))
        proc = path = None
        batch = sbcore.begin_batch()
        try:
            try:
                proc, path = _spawn(xray, build_test_config(obs, ports), "m%d" % ports[0])
                failed = not (_wait_port(ports[0], proc) and _wait_port(ports[-1], proc))
            except CoreError:                                  # the sing-box helper could not start
                failed = True
            if failed:
                if proc is not None and proc.poll() is None:
                    proc.kill()
                sbcore.end_batch(batch)
                if len(obs) > 1:
                    # one broken config makes the whole core refuse to start: split to find the culprit
                    mid = len(obs) // 2
                    run((start, obs[:mid]))
                    run((start + mid, obs[mid:]))
                else:
                    detail = ""
                    try:
                        detail = (proc.stdout.read() or b"").decode("utf-8", "replace") if proc else ""
                    except Exception:                          # noqa: BLE001
                        pass
                    if why_cb is not None:
                        why_cb(start, "core|" + core_reason(detail))
                    cb(start, None)
                return
            try:
                os.remove(path)
            except OSError:
                pass

            def one(k):
                if cancel is not None and cancel.is_set():
                    return
                ms, why = http_ping_why(ports[k], timeout)
                if why_cb is not None:
                    why_cb(start + k, why)
                cb(start + k, ms)

            with ThreadPoolExecutor(max_workers=workers) as ex:
                list(ex.map(one, range(len(obs))))
        except Exception:
            for k in range(len(obs)):
                if why_cb is not None:
                    why_cb(start + k, "core")
                cb(start + k, None)
        finally:
            sbcore.end_batch(batch)
            if proc is not None and proc.poll() is None:
                proc.kill()
            if path:
                try:
                    os.remove(path)
                except OSError:
                    pass

    with ThreadPoolExecutor(max_workers=cores) as ex:
        list(ex.map(run, parts))


def set_system_proxy(enable, server=""):
    if not IS_WIN:
        return
    import ctypes
    import winreg
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                         r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                         0, winreg.KEY_SET_VALUE)
    winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1 if enable else 0)
    if enable:
        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, server)
        winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ,
                          "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;"
                          "172.30.*;172.31.*;192.168.*;<local>")
    winreg.CloseKey(key)
    wininet = ctypes.windll.Wininet
    wininet.InternetSetOptionW(0, 39, 0, 0)  # settings changed
    wininet.InternetSetOptionW(0, 37, 0, 0)  # refresh
