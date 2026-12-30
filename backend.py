"""ZGate backend: everything except the window.

The UI creates one Backend, passes a thread-safe `notify(kind)` callback and reads the public
attributes it needs.  All methods may be called from the UI thread; slow work runs in threads.

notify kinds: "list" (servers / pings changed), "hero" (connection state), "events", "toast",
              "traffic" (twice a second), "settings", "admin" (TUN needs administrator rights)
"""
import collections
import json
import os
import threading
import time
import urllib.parse
import socket
import uuid

import psutil

import compat
import dnsfast
import sbcore
import tun as tunmod
import sharing
from engine import (ping_debug, DATA_DIR, IS_WIN, Core, CoreError, api_add_outbound, api_override, api_stats,
                    api_remove_outbound, build_run_config, free_ports, http_ping, http_speed, ping_many, diagnose,
                    speed_many, warm_core,
                    set_system_proxy)
import parsers
from parsers import extract_links, fetch_subscription, parse_link

CFG_FILE = os.path.join(DATA_DIR, "zvpn.json")
DEFAULTS = {"groups": [], "selected": {"gid": "", "link": ""}, "mode": "system",
            "socks_port": 10808, "http_port": 10809, "auto_switch": True,
            "interval": 10, "fail_limit": 2, "gain_pct": 25, "switch_mode": "stable", "bypass_ir": True,
            "theme": "light", "lang": "en", "close_to_tray": True, "tun": False,
            "watch_clipboard": True, "variants": {}, "kill_switch": True,
            "fast_dns": True, "slow_kbps": 120, "share_on": False, "share_in": "", "share_out": "",
            "share_ssid": "", "share_pass": "", "share_band": "auto", "share_all": False, "tun_auto": False, "share_dns": False, "share_same": False, "share_src": "tunnel", "share_engine": "auto", "usage": {}, "proxy_dirty": False, "onboarded": False}
SUB_INTERVALS = [0, 60, 300, 1800, 3600, 21600, 86400]      # seconds, 0 = manual
FREE_NAMES = ["یک", "دو", "سه", "چهار", "پنج", "شش", "هفت", "هشت", "نه", "ده", "یازده", "دوازده",
              "سیزده", "چهارده", "پانزده", "شانزده", "هفده", "هجده", "نوزده", "بیست"]
UDP_PROTOS = ("Hysteria", "Hysteria2", "TUIC", "WireGuard")        # QUIC / UDP based: no direct TCP check possible
PROTOCOLS = ("vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "wireguard", "tuic", "hysteria", "anytls")


def load_cfg():
    cfg = json.loads(json.dumps(DEFAULTS))
    loaded = False
    for path in (CFG_FILE, CFG_FILE + ".bak"):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                cfg.update(data)
                loaded = True
                break
        except Exception:                                        # noqa: BLE001
            if path == CFG_FILE and os.path.exists(path):        # keep the damaged file for inspection
                try:
                    os.replace(path, path + ".corrupt")
                except OSError:
                    pass
    cfg["_restored"] = loaded and not os.path.exists(CFG_FILE)
    if cfg.get("theme") not in ("dark", "light"):
        cfg["theme"] = "light"
    if cfg.get("lang") not in ("fa", "en"):
        cfg["lang"] = "en"
    if cfg.get("interval") == 15:
        cfg["interval"] = 10
    return cfg


def stale_local_proxy():
    """True when Windows still points at a 127.0.0.1 proxy although no core of ours is running."""
    if not IS_WIN:
        return False
    try:
        import winreg
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        on = winreg.QueryValueEx(k, "ProxyEnable")[0]
        srv = str(winreg.QueryValueEx(k, "ProxyServer")[0])
        winreg.CloseKey(k)
        if not on or not srv.startswith("127.0.0.1:"):
            return False
        port = int(srv.split(":")[1].split(";")[0])
        with socket.socket() as t:
            t.settimeout(0.4)
            return t.connect_ex(("127.0.0.1", port)) != 0        # nothing listening -> stale
    except Exception:                                            # noqa: BLE001
        return False


def fmt_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0


def is_url(s):
    return s.lower().startswith(("http://", "https://"))



def _is_ip_literal(host):
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


class Backend:
    SUB_HIDDEN_MIN = 300          # while the window is hidden, refresh at most every 5 minutes

    def __init__(self, notify=None):
        self.notify_cb = notify or (lambda kind: None)
        self.cfg = load_cfg()
        if not self.cfg.get("hwid"):
            self.cfg["hwid"] = uuid.uuid4().hex[:16]
        parsers.HWID = self.cfg["hwid"]
        self.lock = threading.RLock()
        self.core = Core(self.log)
        self.tun = tunmod.Tun(self.log)
        self.share = sharing.Sharing(self)
        self.info_cache, self.pings, self.hist = {}, {}, {}
        self.state = "off"                 # off | busy | on
        self.exit_ip = self.exit_loc = ""       # address seen from outside while connected
        self.conn = None                   # (gid, link)
        self.sel = None
        self.t0 = 0.0
        self.cur_ping = None
        self.next_check = 0.0
        self.checking = self.switching = False
        self.scan_note = ""
        self.mon_stop = None
        self.proxy_set = False
        self.hot, self.api_port, self.pool, self.tag_n, self.retired = False, 0, {}, 1, []
        self._sbk = {}                                             # pool tag -> sing-box helper key
        self.why_detail = {}                                       # link -> raw error text of the core
        self.why = {}                                              # link -> short failure reason of the last test
        self.fails, self.quarantine, self.speed = {}, {}, {}      # link -> failures / retry time / (KB/s, time)
        self.kick = threading.Event()                            # wake the pilot now (resume, network change)
        self.recovering = False
        self._recovering = False
        self._next_recover = 0.0
        self.standby = None
        self.slow_n, self._speed_due, self._last_speed = 0, 0.0, 0.0
        self._usage_dirty = False
        self.active_tag, self.rot, self.better, self.last_switch = "srv-0", 0, (None, 0), 0.0
        self.better_since, self._weak_n = (None, 0.0), 0
        self._revive_next, self._via_next, self._simplified = {}, {}, {}   # back-off of the revival search, last simplification
        self._redial_at, self._lost_at = 0.0, 0.0
        self.snapshots = collections.deque(maxlen=20)       # what the app saw when the connection was lost
        self.switch_log = collections.deque(maxlen=12)       # times of switches that were not forced by a dead server
        self.test_prog = {}                # group id / "_all" -> [done, total]
        self.checked = set()               # (gid, link) ticked for deletion
        self.fetching = set()
        self.toast_msg = None              # (key, kwargs)
        self.events = collections.deque(maxlen=200)     # (hh:mm, key, kwargs, level)
        self.full_log = collections.deque(maxlen=500)
        self.down_hist = collections.deque([0.0] * 60, maxlen=60)
        self.up_hist = collections.deque([0.0] * 60, maxlen=60)
        self.down_rate = self.up_rate = 0.0
        self.last_t = time.time()
        self.vpn_down = self.vpn_up = 0
        self._st_last = (0, 0)
        self.hidden = False
        self.stop_all = threading.Event()
        self.need_admin_for = None
        s = self.cfg.get("selected") or {}
        if s.get("gid") and self.find_group(s["gid"]) and s.get("link"):
            self.sel = (s["gid"], s["link"])
        tunmod.Tun.cleanup_stale()
        self.share.cleanup_stale()
        if self.cfg.get("tun_auto") and not self.cfg.get("share_on"):
            self.cfg["tun"] = self.cfg["tun_auto"] = False       # TUN was only on for sharing: do not leave it behind
        if not self.cfg.get("share_engine_v2"):                   # the new default: try the own engine first, the Windows hotspot as the fallback
            self.cfg["share_engine"], self.cfg["share_engine_v2"] = "auto", True
            self.save()
        if not self.cfg.get("share_dns_reset_done"):             # older versions switched the DNS option on by default
            self.cfg["share_dns"], self.cfg["share_dns_reset_done"] = False, True
            self.save()
        if self.cfg.get("share_on"):
            self.share.state = "waiting"
        if self.cfg.get("share_ssid"):                           # sharing was used before: look for what it may have left
            tm = threading.Timer(8.0, self.share.check_leftovers)
            tm.daemon = True
            tm.start()
        if self.cfg.get("proxy_dirty") or stale_local_proxy():   # a crash left the system proxy on
            try:
                set_system_proxy(False)
            except Exception:                                    # noqa: BLE001
                pass
            self.cfg["proxy_dirty"] = False
            self.save()

    # ------------------------------------------------------------------ plumbing
    def notify(self, kind):
        try:
            self.notify_cb(kind)
        except Exception:
            pass

    def start(self):
        threading.Thread(target=self._bg_loop, daemon=True).start()
        threading.Thread(target=self._prewarm, daemon=True).start()

    def _prewarm(self):
        """Speed: warm the core binary and resolve the selected server while the user is still looking."""
        try:
            warm_core()
            if self.sel and self.is_real(self.sel[1]):
                self.ob_for(self.sel[1])
        except Exception as e:                                   # noqa: BLE001
            self.log("prewarm: %s" % e)

    def _proxy(self, on, server=""):
        set_system_proxy(on, server)
        self.cfg["proxy_dirty"] = bool(on)
        self.save()

    def log(self, msg):
        self.full_log.append("[%s] %s" % (time.strftime("%H:%M:%S"), msg))
        self.notify("log")

    def event(self, key, level="info", **kw):
        self.full_log.append("[%s] %s %s" % (time.strftime("%H:%M:%S"), key, kw or ""))
        self.events.append((time.strftime("%H:%M"), key, kw, level))
        self.notify("events")

    def say(self, key, **kw):
        self.toast_msg = (key, kw)
        self.notify("toast")

    def save(self):
        """Atomic write (temp file + replace) and a .bak copy: a hang or power cut can no longer wipe the settings."""
        try:
            data = {k: v for k, v in self.cfg.items() if k != "_restored"}
            tmp = CFG_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=1)
                f.flush()
                os.fsync(f.fileno())
            if os.path.exists(CFG_FILE):
                try:
                    os.replace(CFG_FILE, CFG_FILE + ".bak")
                except OSError:
                    pass
            os.replace(tmp, CFG_FILE)
        except Exception:                                        # noqa: BLE001
            pass

    def find_group(self, gid):
        return next((g for g in self.cfg["groups"] if g["id"] == gid), None)

    def get_info(self, link):
        if link not in self.info_cache:
            try:
                self.info_cache[link] = parse_link(link)
            except Exception:
                self.info_cache[link] = None
        return self.info_cache[link]

    def ob_raw(self, link):
        """The outbound of a link with the remembered compatibility variant applied (no network access)."""
        info = self.get_info(link)
        ob = info["outbound"]
        name = self.cfg.get("variants", {}).get(link)
        if not name:
            return ob
        if name.startswith(compat.VIA):                          # reached through another server
            w = name[len(compat.VIA):]
            if w != link and self.is_real(w):
                return compat.via_variant(ob, self.plain_ob(w))
            return ob                                            # that server is gone: try directly
        return compat.by_name(ob, name)

    def plain_ob(self, link):
        """A server's outbound as a helper hop: its own remembered variant (not a via one), ready for Xray."""
        ob = self.get_info(link)["outbound"]
        name = self.cfg.get("variants", {}).get(link)
        if name and not name.startswith(compat.VIA):
            ob = compat.by_name(ob, name)
        return compat.prepare(ob, dns=bool(self.cfg.get("fast_dns", True)))

    def ob_for(self, link):
        """Outbound ready for Xray (certificate pinned when the link asked for "insecure")."""
        return compat.prepare(self.ob_raw(link), dns=bool(self.cfg.get("fast_dns", True)))

    def is_real(self, link):
        info = self.get_info(link)
        return bool(info) and not info.get("info")

    def ports(self):
        return int(self.cfg["socks_port"]), int(self.cfg["http_port"])

    def set_cfg(self, key, value):
        self.cfg[key] = value
        if key == "tun":
            self.cfg["tun_auto"] = False               # a manual choice always wins
        self.save()
        self.notify("settings")

    # ------------------------------------------------------------------ background loop
    def _net_sig(self):
        try:
            st = psutil.net_if_addrs()
            up = psutil.net_if_stats()
            sig = []
            for name, addrs in st.items():
                if name.startswith(("lo", "Loopback", tunmod.NAME)) or not up.get(name) or not up[name].isup:
                    continue
                for a in addrs:
                    if a.family == socket.AF_INET and not a.address.startswith(("127.", "198.18.")):
                        sig.append((name, a.address))
            return tuple(sorted(sig))
        except Exception:                                        # noqa: BLE001
            return None

    def _bg_loop(self):
        n = 0
        last_wall = time.time()
        net = self._net_sig()
        while not self.stop_all.wait(0.5):
            try:
                now = time.time()
                gap, last_wall = now - last_wall, now
                self._sample_traffic()
                n += 1
                if gap > 15 and self.state == "on":                      # the PC was asleep
                    self.on_resume("r_sleep")
                if n % 6 == 0:
                    sig = self._net_sig()
                    if sig is not None and net is not None and sig != net and self.state == "on":
                        self.on_resume("r_network")
                    if sig is not None:
                        net = sig
                if n % 8 == 0 and self.state == "on" and self.tun.up_ok:
                    self._tun_guard_async()                              # routes survive Wi-Fi reconnects / hotspot starts
                if n % 2 == 0 and self.state == "on" and not self._recovering and self.conn \
                        and not self.core_alive() and now >= self._next_recover:
                    self._next_recover = now + 20
                    threading.Thread(target=self.recover, args=("r_core",), daemon=True).start()
                if n % 20 == 0:
                    self._sub_tick()
                if n % 60 == 0 and self._usage_dirty:
                    self._usage_dirty = False
                    self.save()
            except Exception as e:                       # noqa: BLE001
                self.log("bg: %s" % e)

    # ---- usage statistics (per day)
    def _usage_add(self, down=0, up=0, sec=0, sw=0):
        day = time.strftime("%Y-%m-%d")
        u = self.cfg.setdefault("usage", {})
        d = u.setdefault(day, {"d": 0, "u": 0, "s": 0, "w": 0})
        d["d"] += int(down)
        d["u"] += int(up)
        d["s"] += sec
        d["w"] += sw
        if len(u) > 60:
            for k in sorted(u)[:-60]:
                u.pop(k, None)
        self._usage_dirty = True

    def usage_days(self, n=7):
        """[(date, down, up, seconds, switches)] for the last n days, oldest first."""
        out = []
        u = self.cfg.get("usage", {})
        for i in range(n - 1, -1, -1):
            day = time.strftime("%Y-%m-%d", time.localtime(time.time() - i * 86400))
            d = u.get(day, {})
            out.append((day, d.get("d", 0), d.get("u", 0), d.get("s", 0), d.get("w", 0)))
        return out

    def core_alive(self):
        p = self.core.proc
        return p is not None and p.poll() is None

    def on_resume(self, why):
        """After sleep or a network change: look at the connection right away instead of waiting."""
        self.event("e_net_change", "info", why=why)
        if self.tun.up_ok:
            self._tun_guard_async()
        self.kick.set()

    def _tun_guard_async(self):
        """Re-check the tunnel's routes in the background (never blocks the traffic counters), one check at a time."""
        if getattr(self, "_tun_guard_busy", False):
            return
        self._tun_guard_busy = True

        def work():
            try:
                if self.tun.fix_routes():
                    self.log("tun: routes were repaired after a network change")
            except Exception as e:                                       # noqa: BLE001
                self.log("tun guard: %s" % e)
            finally:
                self._tun_guard_busy = False
        threading.Thread(target=work, daemon=True).start()

    def _sample_traffic(self):
        """Traffic that really goes through the VPN (Xray's own counters), not the whole PC."""
        self._tick = getattr(self, "_tick", 0) + 1
        if self._tick % 2:                           # query Xray once a second
            self.notify("traffic")
            return
        now = time.time()
        dt = max(now - self.last_t, 0.001)
        self.last_t = now
        down = up = 0.0
        if self.state == "on" and self.hot and self.api_port:
            st = api_stats(self.api_port)
            if st is not None:
                d, u = st
                ld, lu = self._st_last
                dd = d - ld if d >= ld else d        # a retired outbound's counter vanished
                du = u - lu if u >= lu else u
                self._st_last = (d, u)
                self.vpn_down += dd
                self.vpn_up += du
                self._usage_add(dd, du, dt)
                down, up = dd / dt / 1024.0, du / dt / 1024.0
        self.down_rate, self.up_rate = down, up
        self.down_hist.append(down)
        self.up_hist.append(up)
        self.notify("traffic")

    @property
    def total_down(self):
        return self.vpn_down

    @property
    def total_up(self):
        return self.vpn_up

    # ------------------------------------------------------------------ selection
    def select(self, gid, link):
        self.sel = (gid, link)
        self.cfg["selected"] = {"gid": gid, "link": link}
        self.save()
        self.notify("list")
        self.notify("hero")

    # ------------------------------------------------------------------ groups / import
    def manual_group(self):
        g = self.find_group("manual")
        if not g:
            g = {"id": "manual", "name": "Manual", "url": "", "links": [], "manual": True}
            self.cfg["groups"].append(g)
        return g

    def add_links(self, g, links):
        n = 0
        for l in links:
            if l not in g["links"] and self.get_info(l):
                g["links"].append(l)
                n += 1
        self.save()
        return n

    def detect_import(self, text):
        """What would importing this text do? -> (kind, count) or None. No side effects."""
        text = (text or "").strip()
        if not text or len(text) > 2_000_000:
            return None
        links, _ = extract_links(text)
        if links:
            return ("links", len(links))
        urls = [t for t in text.split() if is_url(t)]
        if len(urls) == 1 and len(text) < 2000:
            return ("sub", 1)
        return None

    def import_text(self, text):
        urls = [t for t in text.split() if is_url(t)]
        links, skipped = extract_links(text)
        added = self.add_links(self.manual_group(), links) if links else 0
        for u in urls:
            self.say("t_fetching")
            threading.Thread(target=self.fetch_new_sub, args=(u,), daemon=True).start()
        if links or skipped:
            self.say("t_added", n=added, k=skipped)
        elif not urls:
            self.say("t_no_links")
        self.notify("list")
        self.notify("hero")

    def fetch_new_sub(self, url):
        existing = next((g for g in self.cfg["groups"] if g.get("url") == url), None)
        try:
            data = fetch_subscription(url)
        except Exception as e:                           # noqa: BLE001
            self.say("t_fetch_fail", err=str(e))
            return
        self.apply_sub(url, data, existing)

    def apply_sub(self, url, data, g=None):
        if not data["links"]:
            self.say("t_sub_empty")
            return
        if not g:
            name = data["title"] or urllib.parse.urlsplit(url).hostname or "Subscription"
            iv = int(data.get("interval") or 0)
            g = {"id": uuid.uuid4().hex[:8], "name": name, "url": url, "links": [],
                 "interval": max(iv, 300) if iv else 3600}
            self.cfg["groups"].append(g)
        g["links"] = data["links"]
        g.update(used=data["used"], total=data["total"], expire=data["expire"], updated=time.time(),
                 checked=time.time())
        self.save()
        self.notify("list")
        real = sum(1 for l in g["links"] if self.is_real(l))
        self.say("t_sub_ok", name=g["name"], n=real, k=data["skipped"])

    def update_group(self, g):
        if g.get("url"):
            threading.Thread(target=self.fetch_new_sub, args=(g["url"],), daemon=True).start()

    def update_all(self):
        n = 0
        for g in self.cfg["groups"]:
            if g.get("url"):
                self.update_group(g)
                n += 1
        self.say("t_updating", n=n) if n else self.say("t_no_subs")

    def edit_group(self, gid, name=None, url=None, interval=None):
        g = self.find_group(gid)
        if not g:
            return
        if name:
            g["name"] = name.strip()
        if interval is not None:
            g["interval"] = int(interval)
        if url is not None and url.strip() != g.get("url", ""):
            g["url"] = url.strip()
            if g["url"]:
                self.update_group(g)
        self.save()
        self.notify("list")

    def delete_group(self, gid):
        g = self.find_group(gid)
        if not g:
            return
        self.cfg["groups"].remove(g)
        self.checked = {k for k in self.checked if k[0] != gid}
        if self.sel and self.sel[0] == gid:
            self.sel = None
        self.save()
        self.notify("list")
        self.notify("hero")

    def delete_links(self, gid, links):
        g = self.find_group(gid)
        if not g:
            return 0
        gone = set(links)
        if self.state == "on" and self.conn and self.conn[0] == gid:
            gone.discard(self.conn[1])
        g["links"] = [l for l in g["links"] if l not in gone]
        self.checked = {k for k in self.checked if not (k[0] == gid and k[1] in gone)}
        for l in gone:
            self.pings.pop(l, None)
            self.hist.pop(l, None)
        if self.sel and self.sel[0] == gid and self.sel[1] in gone:
            self.sel = None
        self.save()
        self.notify("list")
        self.notify("hero")
        return len(gone)

    def real_links(self, g):
        return [l for l in g["links"] if self.is_real(l)]

    def dead_links(self, g):
        return [l for l in self.real_links(g) if self.pings.get(l) is not None and self.pings[l] < 0]

    def toggle_check(self, gid, link):
        k = (gid, link)
        (self.checked.discard if k in self.checked else self.checked.add)(k)
        self.notify("list")

    def toggle_dead(self, g):
        dead = {(g["id"], l) for l in self.dead_links(g)}
        if not dead:
            self.say("t_no_dead")
            return
        if dead <= self.checked:
            self.checked -= dead
        else:
            self.checked |= dead
        self.notify("list")

    def checked_links(self, gid):
        return [k[1] for k in self.checked if k[0] == gid]

    def sort_group(self, g):
        def key(l):
            info = self.get_info(l)
            if info and info.get("info"):
                return (0, 0)
            ms = self.pings.get(l)
            if ms is None:
                return (2, 0)
            return (3, 0) if ms < 0 else (1, ms)
        g["links"].sort(key=key)
        self.save()
        self.notify("list")

    # ---- free configs ----
    def next_free_name(self):
        names = {g["name"] for g in self.cfg["groups"]}
        i = 1
        while True:
            name = "رایگان " + (FREE_NAMES[i - 1] if i <= len(FREE_NAMES) else str(i))
            if name not in names:
                return name
            i += 1

    def import_free(self, text):
        links, _skipped = extract_links(text)
        if links:
            self.make_free_group(links)
            return
        urls = [t for t in text.split() if is_url(t)]
        if not urls:
            self.say("t_no_links")
            return
        self.say("t_fetching")
        for u in urls:
            threading.Thread(target=self.fetch_free, args=(u,), daemon=True).start()

    def fetch_free(self, url):
        try:
            data = fetch_subscription(url)
        except Exception as e:                           # noqa: BLE001
            self.say("t_fetch_fail", err=str(e))
            return
        self.make_free_group(data["links"])

    def make_free_group(self, links):
        uniq, seen = [], set()
        for l in links:
            if l not in seen and self.get_info(l):
                seen.add(l)
                uniq.append(l)
        if not uniq:
            self.say("t_free_none")
            return
        g = {"id": uuid.uuid4().hex[:8], "name": self.next_free_name(), "url": "", "free": True,
             "links": uniq, "updated": time.time()}
        self.cfg["groups"].append(g)
        self.save()
        self.notify("list")
        self.say("t_free_made", name=g["name"], n=len(uniq))
        self.test_group(g)

    # ---- periodic subscription refresh (per-group interval) ----
    def _sub_tick(self):
        for g in list(self.cfg["groups"]):
            url = g.get("url")
            every = int(g.get("interval", 60) or 0)
            if not url or every <= 0:
                continue
            if self.hidden:
                every = max(every, self.SUB_HIDDEN_MIN)
            if url not in self.fetching and time.time() - g.get("checked", 0) >= every:
                g["checked"] = time.time()
                self.fetching.add(url)
                threading.Thread(target=self._refresh_sub, args=(url,), daemon=True).start()

    def _refresh_sub(self, url):
        try:
            data = fetch_subscription(url)
        except Exception:
            data = None
        self.fetching.discard(url)
        g = next((x for x in self.cfg["groups"] if x.get("url") == url), None)
        if not g or not data or not data["links"]:
            return
        changed = (g["links"] != data["links"] or g.get("used") != data["used"]
                   or g.get("total") != data["total"] or g.get("expire") != data["expire"])
        g["links"] = data["links"]
        g.update(used=data["used"], total=data["total"], expire=data["expire"], updated=time.time())
        if changed:
            self.save()
            self.notify("list")

    def copy_json_text(self):
        if not self.sel:
            self.say("t_no_sel")
            return None
        info = self.get_info(self.sel[1])
        if not info:
            return None
        s, h = self.ports()
        cfg = build_run_config(self.ob_raw(self.sel[1]), s, h, self.cfg["bypass_ir"])
        return json.dumps(cfg, indent=2, ensure_ascii=False)

    # ------------------------------------------------------------------ testing
    def _pin(self, ob):
        """tun.pin_outbound, also for the helper server of a "via" variant (its IPs must stay outside the tunnel too)."""
        ob, ips = tunmod.pin_outbound(ob)
        if ob.get("_via"):
            vob, vips = tunmod.pin_outbound(ob["_via"])
            ob["_via"] = vob
            ips = list(ips) + list(vips)
        return ob, ips

    def _prep_outbounds(self, links):
        """Outbounds for testing; in TUN mode their hosts are pinned to IPs and routed outside the tunnel."""
        obs = []
        raw = compat.prepare_many([self.ob_raw(l) for l in links], dns=bool(self.cfg.get("fast_dns", True)))
        for l, ob in zip(links, raw):
            if sbcore.is_sb(ob) and not sbcore.find_singbox():
                obs.append(None)
                self.why[l] = "nocore"
                continue
            if self.tun.up_ok:
                try:
                    ob, ips = self._pin(ob)
                    self.tun.add_routes(ips)
                except CoreError:
                    ob = None
            obs.append(ob)
        return obs

    def ping_links(self, links, gid=None):
        key = gid or "_all"
        valid = [l for l in dict.fromkeys(links) if self.is_real(l)]
        if not valid:
            self.say("t_no_servers_test")
            return
        if key in self.test_prog:
            return
        self.test_prog[key] = [0, len(valid)]
        self.say("t_testing", n=len(valid))
        threading.Thread(target=self._ping_worker, args=(valid, key, gid), daemon=True).start()
        threading.Thread(target=self._progress_ticker, daemon=True).start()

    def _progress_ticker(self):
        while self.test_prog:
            time.sleep(0.5)
            self.notify("list")

    def _ping_worker(self, valid, key, gid):
        prog = self.test_prog[key]
        try:
            obs = self._prep_outbounds(valid)
            idx = [i for i, o in enumerate(obs) if o is not None]
            for i, o in enumerate(obs):
                if o is None:
                    self.record(valid[i], None)
                    self.why.setdefault(valid[i], "tun")
                    prog[0] += 1

            def cb(i, ms):
                self.pings[valid[idx[i]]] = -1 if ms is None else ms
                prog[0] += 1

            def why_cb(i, w):
                w, _, detail = w.partition("|")
                self.why[valid[idx[i]]] = w
                if detail:
                    self.why_detail[valid[idx[i]]] = detail
                    self.log("core error for %s: %s" % (self.get_info(valid[idx[i]])["name"], detail))
                    try:
                        with open(os.path.join(DATA_DIR, "core-errors.txt"), "a", encoding="utf-8") as f:
                            f.write("%s | %s | %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"),
                                                        self.get_info(valid[idx[i]])["name"], detail))
                    except OSError:
                        pass

            ping_many([obs[i] for i in idx], cb, why_cb=why_cb, chunk=70, cores=3, workers=30)
        except CoreError as e:
            self.say("t_error", err=str(e))
        g = self.find_group(gid) if gid else None
        oks = sorted(self.pings[l] for l in valid if self.pings.get(l, -1) >= 0)
        slow = (len(oks) >= 3 and oks[len(oks) // 2] > 1500) or (len(valid) >= 5 and len(oks) < 0.4 * len(valid))   # a lossy line
        try:
            self.heal_dead(valid, slow=slow)
        except Exception as e:                                  # noqa: BLE001
            self.full_log.append("heal error: %r" % (e,))
        try:
            self.simplify_variants(valid)
        except Exception as e:                                  # noqa: BLE001
            self.full_log.append("simplify error: %r" % (e,))
        if any(self.why.get(l) == "nocore" for l in valid) and not getattr(self, "_warned_sb", False):
            self._warned_sb = True
            self.event("e_no_singbox", "warn")
        self.test_prog.pop(key, None)
        if g and g.get("free"):
            self.sort_group(g)
        self.save()
        alive = sum(1 for l in valid if self.pings.get(l, -1) >= 0)
        cnt = collections.Counter(self.why.get(l, "other") for l in valid if self.pings.get(l, -1) < 0)
        for l in [x for x in valid if self.why.get(x) == "core" and self.why_detail.get(x)][:3]:
            self.event("e_core_err", "warn", name=self.get_info(l)["name"], err=self.why_detail[l][:140])
        if cnt:
            top = ",".join("%s:%d" % (k, v) for k, v in cnt.most_common(3))
            self.event("e_why_summary", "warn", top=top)
        self.say("t_test_done", alive=alive, total=len(valid))
        self.notify("list")

    def heal_dead(self, links, limit=250, slow=False):
        """Find out why servers do not answer and fix what can be fixed, then test them again.

        1. calm retest (few probes at a time - mass tests make servers refuse or drop connections)
        2. direct DNS / TCP / TLS diagnosis of what is still dead (the pill then shows the real reason)
        3. servers whose port and TLS answer get alternative connection variants (compat_search)
        """
        dead = [l for l in dict.fromkeys(links) if self.is_real(l) and self.pings.get(l, 0) < 0
                and self.why.get(l) not in ("nocore", "core")][:limit]
        if not dead:
            return
        self.event("e_heal_start", "info", n=len(dead))
        before = len(dead)
        obs = self._prep_outbounds(dead)
        idx = [i for i, o in enumerate(obs) if o is not None]

        def cb(i, ms):
            if ms is not None:
                self.pings[dead[idx[i]]] = ms
                self.why[dead[idx[i]]] = "ok"

        def why_cb(i, w):
            if self.pings.get(dead[idx[i]], -1) < 0:
                self.why[dead[idx[i]]] = w
        if idx:
            try:
                ping_many([obs[i] for i in idx], cb, timeout=12 if slow else 7, chunk=20, cores=2,
                          workers=4 if slow else 6, why_cb=why_cb)
            except CoreError:
                pass
        dead = [l for l in dead if self.pings.get(l, 0) < 0]
        # direct diagnosis, several at a time
        def diag(l):
            info = self.get_info(l)
            if info["proto"] in UDP_PROTOS:
                return l, "udp"
            ss = info["outbound"].get("streamSettings") or {}
            sni = (ss.get("tlsSettings") or ss.get("realitySettings") or {}).get("serverName")
            try:
                r = diagnose(info["host"], info["port"], sni=sni, tls=ss.get("security") == "tls", timeout=4)
            except Exception:                                   # noqa: BLE001
                r = "tcp_timeout"
            return l, r
        from concurrent.futures import ThreadPoolExecutor
        reach = []
        with ThreadPoolExecutor(max_workers=12) as ex:
            for l, r in ex.map(diag, dead):
                if r == "open":
                    reach.append(l)
                    self.why[l] = "open_bad"
                else:
                    self.why[l] = r
        if reach:
            self.compat_search(reach)
        silent = [l for l in dead if self.pings.get(l, 0) < 0 and self.why.get(l) in ("closed", "tcp_timeout", "no_route", "reset")]
        if silent:
            self.via_search(silent)
        left = sum(1 for l in dead if self.pings.get(l, 0) < 0)
        fixed = before - left
        self.event("e_heal_done", "ok" if fixed else "warn", fixed=fixed, left=left)
        self.save()
        self.notify("list")

    def _tun_pin(self, obs):
        """With TUN up, test outbounds must reach their servers outside the tunnel (as the list test does)."""
        if not self.tun.up_ok:
            return list(obs)
        out = []
        for ob in obs:
            if ob is not None:
                try:
                    ob, ips = self._pin(ob)
                    self.tun.add_routes(ips)
                except CoreError:
                    ob = None
            out.append(ob)
        return out

    def _try_variants(self, jobs, timeout=5):
        """jobs = [(link, name, outbound)] -> {link: (name, ms)}: the fastest variant that answers, per link."""
        self._slow_alive = {}
        if not jobs:
            return {}
        obs = self._tun_pin(compat.prepare_many([j[2] for j in jobs]))
        idx = [i for i, o in enumerate(obs) if o is not None]
        res = [None] * len(jobs)

        def cb(i, ms):
            res[idx[i]] = ms
        try:
            ping_many([obs[i] for i in idx], cb, timeout=timeout, cores=3, workers=40)
        except CoreError:
            return {}
        best, slow = {}, {}
        per = {}
        for (l, name, _o), ms in zip(jobs, res):
            e = per.setdefault(l, [0, []])
            e[0] += 1
            if ms is not None and ms >= 0:
                e[1].append((name, ms))                 # jobs are ordered simplest first
        for l, (tested, works) in per.items():
            if not works:
                continue
            if tested >= 3 and len(works) >= 3 and len(works) / float(tested) >= 0.4:
                ms_sorted = sorted(m for _n, m in works)
                slow[l] = ms_sorted[len(ms_sorted) // 2]    # accepts almost any method: only slow, no method needed
                continue
            fastest = min(m for _n, m in works)
            best[l] = next((n, m) for n, m in works if m <= fastest * 1.3 + 200)
        self._slow_alive = slow
        return best

    @staticmethod
    def _due(back_off, links, force):
        """Links whose revival search is not resting (it rests 30 min after a failure, doubling up to 6 h)."""
        if force:
            return list(links)
        now = time.time()
        return [l for l in links if back_off.get(l, (0, 0))[0] <= now]

    @staticmethod
    def _rest(back_off, links, best):
        now = time.time()
        for l in links:
            if l in best:
                back_off.pop(l, None)
            else:
                step = back_off.get(l, (0, 0))[1] + 1
                back_off[l] = (now + min(21600, 1800 * 2 ** (step - 1)), step)

    def _mark_slow_alive(self):
        """Servers that work with almost any method are not dead, only slow on this line: keep them listed as alive."""
        for l, ms in getattr(self, "_slow_alive", {}).items():
            self.pings[l] = ms
            self.why[l] = "ok"
            self._revive_next.pop(l, None)
            self.event("e_slow_alive", "info", name=self.get_info(l)["name"], ms="%d ms" % ms)
        if getattr(self, "_slow_alive", None):
            self._slow_alive = {}
            self.notify("list")

    def _remember_variants(self, best):
        for l, (name, ms) in best.items():
            self.cfg.setdefault("variants", {})[l] = name
            self.pings[l] = ms
            self.why[l] = "ok"
            how = name
            if name.startswith(compat.VIA):
                w = name[len(compat.VIA):]
                how = "via " + (self.get_info(w)["name"] if self.is_real(w) else "another server")
            self.event("e_compat", "ok", name=self.get_info(l)["name"], how=how)
        if len(self.cfg.get("variants", {})) > 3000:
            self.cfg["variants"] = {}
        if best:
            self.save()
            self.notify("list")

    def compat_search(self, links, force=False):
        """Try alternative connection variants for servers that do not answer; remember what works.
        Tier 1: the usual variants.  Tier 2 (only servers still silent): the long tail - more browser fingerprints,
        other TLS fragment sizes, TLS 1.2, Go's own TLS, and the host's other addresses.
        A server that nothing revived rests (30 min, doubling to 6 h) unless the user asks for it (force)."""
        links = [l for l in self._due(self._revive_next, [x for x in links[:30] if self.is_real(x)], force)]
        if not links:
            return 0
        jobs = [(l, name, vo) for l in links for name, vo in compat.variants(self.get_info(l)["outbound"])[:9]]
        best = self._try_variants(jobs)
        slow = dict(getattr(self, "_slow_alive", {}))
        rest = [l for l in links if l not in best and l not in slow][:8]
        jobs2 = []
        for l in rest:
            ob = self.get_info(l)["outbound"]
            jobs2 += [(l, name, vo) for name, vo in compat.variants(ob, True)[len(compat.variants(ob)):]]
            host = compat._addr(ob)
            if host and not _is_ip_literal(host):
                jobs2 += [(l, name, vo) for name, vo in compat.ip_variants(ob, len(dnsfast.resolve(host)))]
        best.update(self._try_variants(jobs2, timeout=6))
        slow.update(getattr(self, "_slow_alive", {}))
        self._slow_alive = slow
        self._rest(self._revive_next, links, dict(best, **{l: 1 for l in slow}))
        self._remember_variants(best)
        self._mark_slow_alive()
        return len(best) + len(slow)

    def via_search(self, links, force=False):
        """Servers whose own address gets no answer from here (refused / silent): try reaching them THROUGH a server
        that works.  If that works the server is alive and only the path from this network is blocked."""
        alive = sorted((ms, l) for l, ms in self.pings.items() if ms is not None and ms >= 0 and self.is_real(l))
        if not alive:
            return 0
        links = self._due(self._via_next, [x for x in links if self.is_real(x)][:6], force)
        jobs = []
        for l in links:
            tgt = self.get_info(l)["outbound"]
            used = 0
            for _ms, w in alive[:8]:
                if w == l or compat._addr(self.get_info(w)["outbound"]) == compat._addr(tgt):
                    continue
                jobs.append((l, compat.VIA + w, compat.via_variant(tgt, self.plain_ob(w))))
                used += 1
                if used >= 2:
                    break
        best = self._try_variants(jobs, timeout=8)
        self._rest(self._via_next, links, best)
        self._remember_variants(best)
        return len(best)

    def simplify_variants(self, links, limit=12):
        """A remembered extra method (fragments, another fingerprint, "via another server") is a cost: slower, more
        load, more to go wrong.  Now and then try the plain connection again; when it works as well, drop the method.
        Via-methods are re-checked every 30 minutes, the others every 6 hours."""
        now = time.time()
        variants = self.cfg.get("variants", {})
        due = []
        for l in links:
            name = variants.get(l)
            if not name or not self.is_real(l) or self.pings.get(l, -1) < 0:
                continue
            if now - self._simplified.get(l, 0) >= (1800 if name.startswith(compat.VIA) else 21600):
                due.append(l)
        due = due[:limit]
        if not due:
            return 0
        for l in due:
            self._simplified[l] = now
        obs = self._tun_pin(compat.prepare_many([self.get_info(l)["outbound"] for l in due],
                                                dns=bool(self.cfg.get("fast_dns", True))))
        idx = [i for i, o in enumerate(obs) if o is not None]
        res = [None] * len(due)

        def cb(i, ms):
            res[idx[i]] = ms
        try:
            ping_many([obs[i] for i in idx], cb, timeout=6, cores=2, workers=12)
        except CoreError:
            return 0
        dropped = 0
        for l, ms in zip(due, res):
            cur = self.pings.get(l, -1)
            if ms is not None and ms >= 0 and (cur < 0 or ms <= cur * 1.3 + 100):      # as good as with the extra method
                variants.pop(l, None)
                self.pings[l] = ms
                self.event("e_compat_plain", "ok", name=self.get_info(l)["name"])
                dropped += 1
        if dropped:
            self.save()
            self.notify("list")
        return dropped

    def diagnose_link(self, link):
        """Explain why a server does not answer: checks DNS, TCP and TLS directly (outside the proxy)."""
        info = self.get_info(link) if self.is_real(link) else None
        if not info:
            return
        if self.why.get(link) == "core" and self.why_detail.get(link):
            self.event("e_core_err", "warn", name=info["name"], err=self.why_detail[link][:140])
            return
        if info["proto"] in UDP_PROTOS:
            self.event("e_diag", "info", name=info["name"], why="d_udp")
            return
        ob = info["outbound"]
        ss = ob.get("streamSettings") or {}
        tls = ss.get("security") in ("tls", "reality")
        sni = (ss.get("tlsSettings") or ss.get("realitySettings") or {}).get("serverName")

        def work():
            r = diagnose(info["host"], info["port"], sni=sni, tls=ss.get("security") == "tls")
            last = self.why.get(link)
            if r == "open":
                # the port and TLS answer, so a failed proxy test points at the protocol layer
                r = "open_bad" if last in ("reset", "timeout", "http", "other") else "open_ok"
            self.event("e_diag", "ok" if r == "open_ok" else "warn", name=info["name"], why="d_" + r)
            self.notify("list")
        threading.Thread(target=work, daemon=True).start()

    def test_group(self, g):
        self.ping_links(g["links"], g["id"])

    def test_selected(self):
        if self.sel:
            self.ping_links([self.sel[1]])
        else:
            self.say("t_no_sel")

    def record(self, link, ms, strict=True):
        """Remember one result.  A background scan (strict=False) does not kill a working server for one missed probe:
        on a slow or lossy line a good server often misses a 4-5 s limit once; it is marked dead on the second miss in a
        row and rested only after four."""
        h = self.hist.setdefault(link, collections.deque(maxlen=12))
        h.append(ms)
        if ms is None:
            n = self.fails.get(link, 0) + 1
            self.fails[link] = n
            if strict or self.pings.get(link, -1) < 0 or n >= 2:
                self.pings[link] = -1
                if self.why.get(link) in (None, "ok"):
                    self.why[link] = "timeout"                   # never "dead, reason: ok"
            if n >= 4:                                           # rest a server that keeps failing for 5 minutes
                self.quarantine[link] = time.time() + 300
        else:
            self.pings[link] = ms
            self.why[link] = "ok"
            self.fails.pop(link, None)
            self.quarantine.pop(link, None)

    # ------------------------------------------------------------------ stable server choice
    def switch_allowed(self, now):
        """At most 3 switches per hour that are not a reaction to a dead server."""
        return sum(1 for t in self.switch_log if now - t < 3600) < 3

    def stats_text(self, link):
        h = [x for x in (self.hist.get(link) or [])]
        ok = sorted(x for x in h if x is not None)
        if not h:
            return "no data"
        return "median %s, %d%% ok, %d samples" % ("%d ms" % ok[len(ok) // 2] if ok else "-", 100 * len(ok) // len(h), len(h))

    def proven(self, link):
        """Enough samples and almost no misses: a lucky pair of fast pings does not make a server good."""
        h = list(self.hist.get(link) or [])
        return len(h) >= 6 and sum(1 for x in h if x is not None) / float(len(h)) >= 0.9

    def pick_candidate(self, alive):
        """Best alive server, preferring ones with a proven record.  alive = [(score, link)] sorted."""
        for _sc, l in alive:
            if self.proven(l):
                return l
        return alive[0][1] if alive else None

    def current_health(self, cur, live, base):
        """('good' | 'weak' | 'bad', detail) for the connected server from its recent probes."""
        h = list(self.hist.get(cur) or [])[-12:]
        if len(h) < 3:
            return "good", ""                                     # too little data to judge a server
        ok = sorted(x for x in h if x is not None)
        rate = len(ok) / float(len(h))
        p50 = ok[len(ok) // 2] if ok else None
        limit = max(800, 2 * base) if base else 800
        sp = self.speed.get(cur)
        slow = bool(sp and time.time() - sp[1] < 1800 and sp[0] < float(self.cfg.get("slow_kbps", 120)))
        detail = "median %s, %d%% ok of %d%s" % ("%d ms" % p50 if p50 is not None else "-", int(rate * 100), len(h),
                                                 ", slow transfer" if slow else "")
        if rate < 0.5 or (live is None and all(x is None for x in h[-3:])):
            return "bad", detail
        if rate < 0.9 or (p50 is not None and p50 > limit) or slow:
            return "weak", detail
        return "good", detail

    def decide_switch(self, cur, live, alive, base, now, forced=False):
        """Stable / balanced policy.  A working server is kept; -> (link, why, detail) or None.
        stable: leave only when the current server is unhealthy.  balanced: also leave for a much better,
        proven server after 5 minutes and 30 minutes on the current one."""
        health, detail = self.current_health(cur, live, base)
        self._weak_n = self._weak_n + 1 if health != "good" else 0
        cand = self.pick_candidate(alive)
        if cand is None:
            self.better_since = (None, 0.0)
            return None
        why_text = "current: %s; new: %s" % (detail, self.stats_text(cand))
        if health == "bad":
            if now - self.last_switch > 20:
                return cand, "w_weak", why_text
            return None
        if health == "weak" and self._weak_n >= 3:                # three scans in a row (about 30 s)
            if self.switch_allowed(now) and (forced or now - self.last_switch > 120):
                return cand, "w_weak", why_text
            return None
        if self.cfg.get("switch_mode", "stable") == "balanced":
            cs, bs = self.score(cur), self.score(cand)
            if cs is not None and bs is not None and bs < cs * 0.5 and cs - bs >= 200 and self.proven(cand):
                bl, since = self.better_since
                if bl != cand:
                    self.better_since = (cand, now)
                    return None
                if now - since >= 300 and now - self.last_switch >= 1800 and self.switch_allowed(now):
                    self.better_since = (None, 0.0)
                    return cand, "w_faster", why_text
                return None
        self.better_since = (None, 0.0)
        return None

    def score(self, link):
        """Lower is better: smoothed latency + jitter, heavily penalising failures."""
        h = self.hist.get(link)
        if not h:
            return None
        vals = [x for x in h if x is not None]
        if not vals:
            return 1e9
        ew = vals[0]
        for v in vals[1:]:
            ew = 0.5 * ew + 0.5 * v
        mean = sum(vals) / len(vals)
        jitter = sum(abs(v - mean) for v in vals) / len(vals)
        fail = 1.0 - len(vals) / float(len(h))
        sc = ew + 1.5 * jitter + 800 * fail
        if h[-1] is None:
            sc += 600
        sp = self.speed.get(link)
        if sp and time.time() - sp[1] < 1800:            # real throughput matters, not only latency
            sc += 300 * max(0.0, 1.0 - sp[0] / 1500.0)
        return sc

    # ------------------------------------------------------------------ connect / disconnect
    def power(self):
        if self.state == "busy":
            return
        if self.state == "on":
            self.disconnect()
        else:
            self.connect()

    def connect(self):
        if not self.sel:
            self.say("t_no_sel")
            return
        if self.state == "busy":
            return
        if not self.is_real(self.sel[1]):
            self.say("t_not_server")
            return
        if self.state == "on" and self.hot and self.conn and self.sel != self.conn:
            threading.Thread(target=self.hot_switch, args=(self.sel[0], self.sel[1], "w_manual"),
                             daemon=True).start()
            return
        self._set_state("busy")
        threading.Thread(target=self._connect_thread, args=self.sel, daemon=True).start()

    def _set_state(self, s):
        self.state = s
        dnsfast.PROXY_PORT = self.ports()[0] if s == "on" else None      # names can then be resolved through the VPN
        if s == "on":
            self.refresh_exit_ip()
        elif s == "off":
            self.exit_ip = self.exit_loc = ""
        self.notify("hero")

    def refresh_exit_ip(self):
        """Ask a neutral echo service which address the outside world sees (through the VPN)."""
        if getattr(self, "_exit_busy", False):
            return
        self._exit_busy = True

        def parse(url, txt):
            txt = txt.strip()
            if "cdn-cgi/trace" in url:
                d = dict(l.split("=", 1) for l in txt.splitlines() if "=" in l)
                return d.get("ip", ""), d.get("loc", "")
            if "ip-api" in url:
                a = txt.split()
                return (a[0], a[1] if len(a) > 1 else "") if a else ("", "")
            return txt.split()[0] if txt else "", ""

        def work():
            import urllib.request as ur
            urls = ("http://1.1.1.1/cdn-cgi/trace", "https://www.cloudflare.com/cdn-cgi/trace",
                    "https://api.ipify.org", "http://ip-api.com/line/?fields=query,countryCode",
                    "https://ifconfig.me/ip")
            try:
                for attempt in range(4):
                    time.sleep(1.5 + attempt * 3)
                    if self.state != "on":
                        return
                    _s, h = self.ports()
                    px = "http://127.0.0.1:%d" % h
                    op = ur.build_opener(ur.ProxyHandler({"http": px, "https": px}))
                    for u in urls:
                        try:
                            txt = op.open(u, timeout=7).read(400).decode("utf-8", "replace")
                            ip, loc = parse(u, txt)
                        except Exception:                           # noqa: BLE001
                            continue
                        if ip and len(ip) < 64:
                            self.exit_ip, self.exit_loc = ip, loc
                            return
            finally:
                self._exit_busy = False
                self.notify("hero")
        threading.Thread(target=work, daemon=True).start()

    def _launch_core(self, link, tun_on):
        """Start the core for `link`; returns the server IPs (TUN host routes)."""
        ob, ips = self.ob_for(link), []
        if tun_on:
            ob, ips = self._pin(ob)
        s, h = self.ports()
        api = free_ports(1)[0]
        cfg = build_run_config(ob, s, h, bool(self.cfg["bypass_ir"]) and not tun_on, api_port=api)
        self._sbk = {"srv-0": sbcore.key_of(ob)} if sbcore.is_sb(ob) else {}
        with self.lock:
            self.core.start(cfg, h)
            self.api_port = api
            self.hot = api_override(api, "srv-0")      # hot-swap mode if the core's API answers
            self.pool, self.tag_n, self.retired, self.active_tag = {"srv-0": link}, 1, [], "srv-0"
            self.standby = None
            self._st_last = (0, 0)
        return ips

    def connect_core(self, gid, link):
        info = self.get_info(link)
        if not info:
            raise CoreError("Invalid server link.")
        tun_on = bool(self.cfg.get("tun"))
        if tun_on:
            if not tunmod.is_admin():
                raise tunmod.NeedAdmin("admin")
            if not tunmod.available():
                raise CoreError("TUN needs tun2socks.exe and wintun.dll next to the program.")
        self.tun_failed = False
        ips = self._launch_core(link, tun_on)
        s, h = self.ports()
        with self.lock:
            if tun_on:
                try:
                    tunmod.PREFER_IF = self.share.preferred_input()
                    tunmod.LOG_LEVEL = "info" if self.cfg.get("share_on") else "warn"
                    self.tun.up(s, ips)
                except Exception as e:
                    self.tun_failed = True
                    self.log("TUN failed: %s" % e)
                    self.core.stop()
                    raise
            elif self.cfg["mode"] == "system":
                self._proxy(True, "127.0.0.1:%d" % h)
                self.proxy_set = True
        self.conn = (gid, link)
        return info

    # ---- recovery: kill switch keeps proxy / routes in place while the core comes back
    def _fallbacks(self, gid, link):
        g = self.find_group(gid)
        cands = [l for l in (g["links"] if g else []) if l != link and self.is_real(l) and self.score(l) is not None]
        return sorted(cands, key=lambda l: self.score(l))[:5]

    def recover(self, why):
        if self._recovering or self.state != "on" or not self.conn:
            return
        self._recovering = self.recovering = True
        self.notify("hero")
        try:
            self.event("e_recover", "warn", why=why)
            gid, link = self.conn
            tun_on = bool(self.cfg.get("tun"))
            for cand in [link] + self._fallbacks(gid, link):
                if self.state != "on" or self.stop_all.is_set():
                    return
                try:
                    if self.core_alive():
                        self.core.stop()
                    ips = self._launch_core(cand, tun_on)
                    if tun_on and self.tun.up_ok:
                        self.tun.add_routes(ips)
                except Exception as e:                               # noqa: BLE001
                    self.log("recover: %s" % e)
                    continue
                ms = http_ping(self.ports()[1], 6)
                if ms is not None:
                    self.conn = (gid, cand)
                    self.cur_ping = ms
                    if cand != link:
                        self.select(gid, cand)
                    self.record(cand, ms)
                    self.event("e_recovered", "ok", name=self.get_info(cand)["name"])
                    return
            self.event("e_recover_fail", "warn")
            if not self.cfg.get("kill_switch", True):
                self.disconnect()
        finally:
            self._recovering = self.recovering = False
            self.notify("hero")
            self.notify("list")

    def _connect_thread(self, gid, link):
        try:
            if self.pings.get(link, 0) < 0:                     # also when a remembered variant exists: it may have gone stale
                self.compat_search([link], force=True)
            info = self.connect_core(gid, link)
        except tunmod.NeedAdmin:
            self._set_state("off")
            self.notify("admin")
            return
        except Exception as e:                           # noqa: BLE001
            self._set_state("off")
            self.event("e_connect_failed", "warn", err=str(e))
            self.say("t_connect_failed", err=str(e))
            if getattr(self, "tun_failed", False) and self.cfg.get("tun_auto"):
                # TUN was only switched on for sharing and it does not work here: give the VPN back
                self.cfg["tun"] = self.cfg["tun_auto"] = self.cfg["share_on"] = False
                self.save()
                self.share.state = "off"
                self.event("e_share_tun_off", "warn")
                self.notify("share")
            return
        self.event("e_connected", "ok", name=info["name"])
        self.vpn_down = self.vpn_up = 0
        self._st_last = (0, 0)
        self.t0 = time.time()
        self.cur_ping = None
        self._set_state("on")
        self.notify("list")
        self.share.on_vpn_up()
        if self.mon_stop:
            self.mon_stop.set()
        self.mon_stop = threading.Event()
        threading.Thread(target=self.pilot_loop if self.hot else self.legacy_loop,
                         args=(self.mon_stop,), daemon=True).start()
        threading.Thread(target=self.watch_loop, args=(self.mon_stop,), daemon=True).start()
        s, h = self.ports()
        if self.cfg["mode"] != "system" and not self.cfg.get("tun"):
            self.say("t_proxy_only", s=s, h=h)

    def disconnect(self):
        if self.mon_stop:
            self.mon_stop.set()
        self.cleanup()
        if self.cfg.get("share_on"):
            self.share.state = "waiting"
            self.notify("share")
        self.conn = None
        self.cur_ping = None
        self._set_state("off")
        self.notify("list")
        self.event("e_disconnected", "info")

    def cleanup(self):
        try:
            self.share.cancel()
            self.share.stop(quiet=True)
        except Exception:
            pass
        try:
            self.tun.down()
        except Exception:
            pass
        try:
            self.core.stop()
        finally:
            if self.proxy_set:
                try:
                    self._proxy(False)
                except Exception:
                    pass
                self.proxy_set = False

    def shutdown(self):
        self.stop_all.set()
        if self.mon_stop:
            self.mon_stop.set()
        self.cleanup()
        self.save()

    def relaunch_admin(self):
        return tunmod.relaunch_as_admin(("--autoconnect",))

    # ------------------------------------------------------------------ smart pilot
    def _add_to_pool(self, link, fresh=False):
        """Make `link` available as an outbound of the running core (no traffic yet). -> tag or None.
        fresh=True always makes a NEW outbound (new connections, new source ports) even if the link is loaded."""
        info = self.get_info(link)
        with self.lock:
            tag = None if fresh else next((t for t, l in reversed(list(self.pool.items())) if l == link), None)   # the newest
            if tag is not None:
                return tag
            ob = self.ob_for(link)
            if self.tun.up_ok:
                try:
                    ob, ips = self._pin(ob)
                    self.tun.add_routes(ips)
                except CoreError as e:
                    self.event("e_add_fail", "warn", name=info["name"], err=str(e)[:120])
                    self.log(str(e))
                    return None
            tag = "srv-%d" % self.tag_n
            self.tag_n += 1
            try:
                added = api_add_outbound(self.api_port, tag, ob)
            except CoreError as e:                                 # e.g. the sing-box helper could not start
                self.event("e_add_fail", "warn", name=info["name"], err=str(e)[:120])
                self.log("add failed: %s" % e)
                return None
            if not added:
                import engine
                self.event("e_add_fail", "warn", name=info["name"], err=engine.LAST_API_ERROR[:120])
                self.log("add failed for %s: %s" % (info["name"], engine.LAST_API_ERROR))
                return None
            self.pool[tag] = link
            if sbcore.is_sb(ob):
                self._sbk[tag] = sbcore.key_of(ob)
            return tag

    def stage_standby(self, link):
        """Keep the best alternative server loaded in the core, so a failover is just one API call."""
        if not self.hot or link == self.standby or self.state != "on" or self.switching:
            return
        old = self.standby
        if self._add_to_pool(link) is None:
            return
        self.standby = link
        if old and old != link and self.conn and old != self.conn[1]:
            tag = next((t for t, l in self.pool.items() if l == old), None)
            if tag and tag != self.active_tag:
                self.retired.append((tag, time.time()))

    def hot_switch(self, gid, link, why, detail="", fresh=False):
        """Move new connections to another server instantly, without restarting the core."""
        info = self.get_info(link)
        if not info or not self.hot or self.state != "on":
            return False
        self.switching = True
        self.notify("hero")
        try:
            with self.lock:
                tag = self._add_to_pool(link, fresh)
                if tag is None:
                    return False
                prev_tag, prev = self.active_tag, self.conn
                if not api_override(self.api_port, tag):
                    self.event("e_switch_fail", "warn")
                    return False
                self.active_tag = tag
                self.conn = (gid, link)
            ms = http_ping(self.ports()[1], 6)
            if ms is None and why != "w_manual":
                with self.lock:                                   # roll back, the old path is still there
                    if api_override(self.api_port, prev_tag):
                        self.active_tag, self.conn = prev_tag, prev
                self.record(link, None)
                self.event("e_rollback", "warn", name=info["name"])
                return False
            self.retired.append((prev_tag, time.time()))
            if self.standby == link:
                self.standby = None
            self.select(gid, link)
            self.cur_ping = ms
            self.t0 = time.time()
            self.last_switch = time.time()
            self.slow_n = 0
            self.exit_ip = ""
            self.refresh_exit_ip()
            self._usage_add(sw=1)
            if ms is not None:
                self.record(link, ms)
            if why in ("w_weak", "w_faster", "w_slow"):
                self.switch_log.append(time.time())
            self.event("e_switched", "ok", why=why, name=info["name"],
                       ms=("%d ms" % ms) if ms is not None else "—")
            if detail:
                self.event("e_switch_why", "info", detail=detail)
            return True
        finally:
            self.switching = False
            self.notify("hero")
            self.notify("list")

    def reap_outbounds(self):
        """Drop retired outbounds a minute after a switch so old connections can finish."""
        keep = []
        for tag, t in self.retired:
            if tag != self.active_tag and self.pool.get(tag) != self.standby and time.time() - t > 90:
                api_remove_outbound(self.api_port, tag)
                self.pool.pop(tag, None)
            elif tag != self.active_tag:
                keep.append((tag, t))
        self.retired = keep
        if self._sbk:
            sbcore.keep_only({self._sbk[t] for t in self.pool if t in self._sbk})

    def scan_set(self, g):
        now = time.time()
        cur_link = self.conn[1] if self.conn else None
        links = [l for l in g["links"] if self.is_real(l)
                 and (self.quarantine.get(l, 0) <= now or l == cur_link)]
        if len(links) <= 40:
            return links
        cur = self.conn[1]
        ranked = sorted((l for l in links if l != cur and self.score(l) is not None), key=self.score)
        pick = [cur] + ranked[:14]
        chosen = set(pick)
        rest = [l for l in links if l not in chosen]
        n = 25
        start = self.rot % max(1, len(rest))
        pick += (rest[start:] + rest[:start])[:n]
        self.rot += n
        return pick

    def pilot_loop(self, stop):
        wait, forced = 2, False
        while True:
            self.next_check = time.time() + wait
            end = time.time() + wait
            forced = False
            while time.time() < end:
                if stop.wait(0.5):
                    return
                if self.kick.is_set():
                    self.kick.clear()
                    forced = True
                    time.sleep(1.5)                      # let the network settle first
                    break
            t0 = time.time()
            try:
                self.pilot_cycle(stop, forced)
            except Exception as e:                       # noqa: BLE001
                self.log("pilot: %s" % e)
            self.checking = False
            self.notify("hero")
            wait = max(2, int(self.cfg["interval"]) - (time.time() - t0))

    def watch_loop(self, stop):
        """Light liveness probe every 3 s: two misses -> fail over now instead of at the next scan."""
        fails = 0
        while not stop.wait(3):
            if self.state != "on" or self.switching or self._recovering or not self.core_alive():
                fails = 0
                continue
            ms = http_ping(self.ports()[1], 3)
            if ms is not None:
                fails = 0
                self.cur_ping = ms
                continue
            fails += 1
            self.cur_ping = None
            self.notify("hero")
            if fails >= 2:
                fails = 0
                self.on_connection_lost()

    def on_connection_lost(self):
        """The live probe missed twice.  1) record what the situation looks like (in the background), 2) re-dial the SAME
        server with brand-new connections - what a manual disconnect / connect does and what often revives a connection
        that a network device has cut, 3) only if that does not help, fail over to another server."""
        now = time.time()
        self._lost_at = now
        self.snapshot_async("the live probe missed twice")
        if not (self.cfg["auto_switch"] and self.hot and self.conn):
            return
        gid, cur = self.conn
        if now - self._redial_at > 90:                           # one re-dial per 90 s: do not loop on a dead line
            self._redial_at = now
            if self.hot_switch(gid, cur, "w_redial", "same server, new connections", fresh=True):
                self.event("e_redial_ok", "ok", name=self.get_info(cur)["name"])
                return
            self.event("e_redial_failed", "warn", name=self.get_info(cur)["name"])
        self.fast_failover()

    # ------------------------------------------------------------------ snapshot of a lost connection
    def snapshot_async(self, trigger):
        if getattr(self, "_snap_busy", False) or time.time() - getattr(self, "_snap_at", 0) < 30:
            return
        self._snap_busy, self._snap_at = True, time.time()

        def work():
            try:
                text = self.take_snapshot(trigger)
                self.snapshots.append(text)
                try:
                    with open(os.path.join(DATA_DIR, "failure-snapshots.txt"), "a", encoding="utf-8") as f:
                        f.write(text + "\n\n")
                except OSError:
                    pass
                self.event("e_snapshot", "info")
            except Exception as e:                                # noqa: BLE001
                self.log("snapshot: %r" % (e,))
            finally:
                self._snap_busy = False
        threading.Thread(target=work, daemon=True).start()

    def take_snapshot(self, trigger):
        """What the situation looks like right now, in plain lines (no secrets): the connected server reached directly,
        a brand-new connection through a test core, a few other servers, the gateway, session age and volume."""
        import connreport
        lines = ["=== Connection lost | %s | %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), trigger)]
        if not self.conn or self.state != "on":
            return "\n".join(lines + ["  (no connection)"])
        gid, cur = self.conn
        info = self.get_info(cur)
        ob = info["outbound"]
        ss = ob.get("streamSettings") or {}
        host = compat._addr(ob)
        up = time.time() - getattr(self, "t0", time.time())
        lines.append("  server: %s | %s %s/%s | %s:%s | variant=%s" % (
            connreport.scrub(info["name"])[:50], info["proto"], ss.get("network", "tcp"), ss.get("security", "none"), host,
            info["port"], self.cfg.get("variants", {}).get(cur, "-")[:40]))
        lines.append("  session: up %d s | down %.1f MB | up %.1f MB | TUN=%s mode=%s" % (
            up, self.vpn_down / 1048576.0, self.vpn_up / 1048576.0, self.tun.up_ok, self.cfg.get("mode")))
        # 1) the connected server, reached directly (its route is outside the tunnel)
        ips = [host] if _is_ip_literal(host) else dnsfast.resolve(host)
        tls = ss.get("security") in ("tls", "reality")
        tlsd = ss.get("tlsSettings") or ss.get("realitySettings") or {}
        direct = []
        for ip in ips[:2]:
            d = connreport.probe_detail(ip, info["port"], tlsd.get("serverName") or (None if _is_ip_literal(host) else host),
                                        tls, 4, tlsd.get("alpn") or None)
            direct.append(d)
            lines.append("  direct %s:%s -> %s" % (ip, info["port"], (
                "TCP %d ms%s" % (d["tcp_ms"], " + TLS %d ms" % d["tls_ms"] if d.get("tls_ms") else "")) if d["ok"] else
                "%s at %s (%s)" % (d["reason"], d["stage"], d.get("err", "")[:90])))
        # 2) a brand-new connection to the same server through a test core: flow cut or address blocked?
        try:
            obs = self._prep_outbounds([cur])
            fresh = obs[0] if obs else None
            if fresh is None:
                lines.append("  new connection test: skipped (config not ready)")
            else:
                ms, why, log = ping_debug(fresh, 8)
                lines.append("  new connection through a test core: %s" % (("%d ms" % ms) if ms is not None else "FAILED (%s)" % why))
                if ms is None:
                    seen = set()
                    for ln in log:
                        low = ln.lower()
                        if any(k in low for k in ("failed to", "refus", "timeout", "reset", "handshake", "certificate")) \
                                and not any(n in low for n in ("failed to read http request", "connection ends")):
                            txt = connreport.scrub(ln)[:200]
                            if txt not in seen and len(seen) < 4:
                                seen.add(txt)
                                lines.append("    core said: " + txt)
        except Exception as e:                                    # noqa: BLE001
            lines.append("  new connection test: could not run (%s)" % str(e)[:80])
        # 3) the main connection itself, once more
        live = http_ping(self.ports()[1], 4)
        lines.append("  main connection now: %s" % (("%d ms" % live) if live is not None else "no answer"))
        # 4) a few other servers (their routes are pinned outside the tunnel first)
        g = self.find_group(gid)
        others = [l for l in (g["links"] if g else []) if l != cur and self.is_real(l)
                  and compat._addr(self.get_info(l)["outbound"]) != host][:3]
        for l in others:
            oi = self.get_info(l)
            oh = compat._addr(oi["outbound"])
            oips = [oh] if _is_ip_literal(oh) else dnsfast.resolve(oh)
            if not oips:
                continue
            if self.tun.up_ok:
                try:
                    self.tun.add_routes(oips[:1])
                except CoreError:
                    pass
            d = connreport.probe_detail(oips[0], oi["port"], None, False, 3)
            lines.append("  other server %s:%s -> %s" % (oips[0], oi["port"], "TCP %d ms" % d["tcp_ms"] if d["ok"] else d["reason"]))
        # 5) the local gateway (is the link to the router / phone alive?)
        gw = getattr(self.tun, "gw", None)
        if gw and IS_WIN:
            try:
                import subprocess
                out = subprocess.run(["ping", "-n", "1", "-w", "1500", gw], capture_output=True, timeout=6,
                                     stdin=subprocess.DEVNULL, creationflags=0x08000000).stdout.decode("oem", "replace")
                lines.append("  gateway %s: %s" % (gw, "answers" if "TTL=" in out else "no answer"))
            except Exception:                                     # noqa: BLE001
                pass
        # 6) reading
        d0 = direct[0] if direct else None
        if d0 and not d0["ok"] and d0["stage"] == "tcp":
            lines.append("  reading: the server's address does not answer directly (%s): this network blocks it or the server is down" % d0["reason"])
        elif live is not None:
            lines.append("  reading: the main connection answers again; it was a short outage")
        elif lines and any("new connection through a test core: " in x and "ms" in x for x in lines):
            lines.append("  reading: a NEW connection works while the main one did not: the old connections were cut (a re-dial fixes it)")
        else:
            lines.append("  reading: new connections fail too although the address is reachable: the traffic itself is being cut (DPI / throttling)")
        return "\n".join(lines)

    def fast_failover(self):
        if not (self.cfg["auto_switch"] and self.hot and self.conn):
            return
        sb = self.standby
        if sb and sb != self.conn[1] and self.pings.get(sb, -1) >= 0:
            if self.hot_switch(self.conn[0], sb, "w_down"):
                return
        self.kick.set()                                  # no ready standby: run a full scan now

    def measure_speeds(self, cur, cands, stop):
        """Throughput of the current server (through the live proxy) and of a few candidates."""
        sp = http_speed(self.ports()[1], 120_000, 10)
        self._last_speed = time.time()
        if sp is not None:
            self.speed[cur] = (sp, time.time())
        thr = float(self.cfg.get("slow_kbps", 120))
        if sp is None or sp >= thr:
            self.slow_n = 0
            return None
        self.slow_n += 1
        if self.slow_n < 2:
            self._speed_due = time.time() + 45           # confirm with a second measurement soon
            return None
        obs = self._prep_outbounds(cands)
        idx = [i for i, o in enumerate(obs) if o is not None]
        got = {}

        def cb(i, v):
            l = cands[idx[i]]
            if v is not None:
                self.speed[l] = (v, time.time())
                got[l] = v
        try:
            speed_many([obs[i] for i in idx], cb, nbytes=120_000, cancel=stop)
        except CoreError:
            return None
        best = max(got.items(), key=lambda kv: kv[1], default=None)
        if best and best[1] > max(2 * sp, 250):
            return best[0]
        return None

    def pilot_cycle(self, stop, forced=False):
        if self.state != "on" or not self.conn:
            return
        gid, cur = self.conn
        g = self.find_group(gid)
        self.reap_outbounds()
        self.checking, self.scan_note = True, "checking"
        self.notify("hero")
        lv = {}
        lt = threading.Thread(target=lambda: lv.update(ms=http_ping(self.ports()[1], 3)), daemon=True)
        lt.start()
        cands = self.scan_set(g) if g else [cur]
        if cur not in cands:
            cands.append(cur)
        self.scan_note = "scanning:%d" % len(cands)
        self.notify("hero")
        res = {}
        obs = self._prep_outbounds(cands)
        idx = [i for i, o in enumerate(obs) if o is not None]

        def cb(i, ms):
            l = cands[idx[i]]
            res[l] = ms
            self.record(l, ms, strict=False)

        try:
            ping_many([obs[i] for i in idx], cb, timeout=5, chunk=25, cores=2, workers=20, cancel=stop)
        except CoreError as e:
            self.event("e_core_start_err", "warn", err=str(e))
            return
        lt.join(4)
        live = lv.get("ms")
        if live is not None:
            self.cur_ping = live
        self.checking = False
        if stop.is_set() or self.state != "on" or not self.conn or self.conn[1] != cur:
            return
        self.notify("list")
        if not self.cfg["auto_switch"]:
            return
        alive = sorted((self.score(l), l) for l in cands if l != cur and res.get(l) is not None)
        cur_dead = live is None and res.get(cur) is None
        mode = self.cfg.get("switch_mode", "stable")
        if cur_dead:
            self.cur_ping = None
            if alive:
                self.hot_switch(gid, (alive[0][1] if mode == "fast" else self.pick_candidate(alive)), "w_down")
            else:
                self.event("e_no_alive", "warn")
            self.better = (None, 0)
            return
        if not alive:
            self.better = (None, 0)
            return
        self.stage_standby(alive[0][1] if mode == "fast" else self.pick_candidate(alive))
        now = time.time()
        if now - self._last_speed > 180 or (self._speed_due and now >= self._speed_due):
            self._speed_due = 0.0
            fast = self.measure_speeds(cur, [l for _s, l in alive[:3]], stop)
            if fast and (now - self.last_switch > 30 if mode == "fast"
                         else now - self.last_switch > 120 and self.switch_allowed(now)):
                self.hot_switch(gid, fast, "w_slow", "transfer speed of the current server stayed below the limit")
                self.better = (None, 0)
                return
        if mode != "fast":
            base = min((res[l] for l in cands if res.get(l) is not None), default=None)
            pick = self.decide_switch(cur, live, alive, base, now, forced)
            if pick:
                self.hot_switch(gid, pick[0], pick[1], pick[2])
            return
        cs, (bs, best) = self.score(cur), alive[0]
        gain = 1.0 - float(self.cfg.get("gain_pct", 25)) / 100.0
        if cs is not None and bs < cs * gain and cs - bs >= 40 and (forced or time.time() - self.last_switch > 20):
            n = self.better[1] + 1 if self.better[0] == best else 1
            self.better = (best, n)
            if n >= 2 or forced:                         # confirmed on two scans in a row
                self.better = (None, 0)
                self.hot_switch(gid, best, "w_faster")
        else:
            self.better = (None, 0)

    def legacy_loop(self, stop):
        """Fallback for cores without the API: ping, and restart on the best server after failures."""
        fails, wait = 0, 2
        while True:
            self.next_check = time.time() + wait
            if stop.wait(wait):
                return
            wait = int(self.cfg["interval"])
            if self.state != "on":
                continue
            ms = http_ping(self.ports()[1])
            if ms is not None:
                fails = 0
                self.cur_ping = ms
                if self.conn:
                    self.record(self.conn[1], ms)
                continue
            fails += 1
            self.cur_ping = None
            if fails >= int(self.cfg["fail_limit"]) and self.cfg["auto_switch"]:
                fails = 0
                g = self.find_group(self.conn[0])
                cur = self.conn[1]
                cands = [l for l in (g["links"] if g else []) if l != cur and self.is_real(l)][:60]
                res = []
                try:
                    obs = self._prep_outbounds(cands)
                    ping_many([o for o in obs if o], lambda i, ms: res.append((ms, cands[i])), cancel=stop)
                except CoreError:
                    continue
                alive = sorted((ms, l) for ms, l in res if ms is not None)
                if alive and not stop.is_set():
                    try:
                        self.connect_core(g["id"], alive[0][1])
                        self.select(g["id"], alive[0][1])
                        self.event("e_switched", "ok", why="w_down", name=self.get_info(alive[0][1])["name"],
                                   ms="%d ms" % alive[0][0])
                    except Exception as e:               # noqa: BLE001
                        self.event("e_connect_failed", "warn", err=str(e))

    # ------------------------------------------------------------------ OS integration
    def protocols_registered(self):
        if not IS_WIN:
            return False
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\vless\shell\open\command") as k:
                v = winreg.QueryValue(k, "").lower()
                return "zdgate" in v or "zgate" in v
        except OSError:
            return False

    def register_protocols(self, enable, exe_cmd):
        """Let vless:// vmess:// trojan:// ss:// links open in ZGate (per user, no admin needed)."""
        if not IS_WIN:
            return False
        import winreg
        try:
            for p in PROTOCOLS:
                base = r"Software\Classes\%s" % p
                if enable:
                    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base) as k:
                        winreg.SetValue(k, "", winreg.REG_SZ, "URL:%s Zdgate" % p)
                        winreg.SetValueEx(k, "URL Protocol", 0, winreg.REG_SZ, "")
                    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base + r"\shell\open\command") as k:
                        winreg.SetValue(k, "", winreg.REG_SZ, '%s "%%1"' % exe_cmd)
                else:
                    for sub in (r"\shell\open\command", r"\shell\open", r"\shell", ""):
                        try:
                            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, base + sub)
                        except OSError:
                            pass
            return True
        except OSError:
            return False
