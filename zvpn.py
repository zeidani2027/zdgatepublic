"""
ZGate - a small Windows VPN/proxy client.
Imports subscriptions and vless/vmess/trojan/ss links, connects through the Xray core,
tests servers, auto-switches when the connection drops, and shows live traffic.
"""
import atexit
import collections
import json
import os
import queue
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
import urllib.parse
import uuid
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

import psutil

import gfx
import theme
from engine import (DATA_DIR, IS_WIN, Core, CoreError, build_run_config, find_xray, http_ping,
                    api_add_outbound, api_override, api_remove_outbound, free_ports, ping_many,
                    ping_servers, set_system_proxy)
from parsers import extract_links, fetch_subscription, parse_link
from theme import THEMES, fpx, mix, px
from widgets import IconBtn, Popup, RBtn, Toggle, ellipsize

CFG_FILE = os.path.join(DATA_DIR, "zvpn.json")
DEFAULTS = {"groups": [], "selected": {"gid": "", "link": ""}, "mode": "system",
            "socks_port": 10808, "http_port": 10809, "auto_switch": True,
            "interval": 10, "fail_limit": 2, "gain_pct": 25, "bypass_ir": True,
            "theme": "dark", "native_frame": False, "close_to_tray": True}
MODE_LABEL = {"system": "System proxy", "proxy": "Proxy only"}
MIN_W, MIN_H = 940, 620      # logical pixels


def enable_dpi_awareness():
    """Ask Windows not to bitmap-stretch the window (that is what makes it blurry)."""
    if not IS_WIN:
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("ZGate.Client")
    except Exception:
        pass


def detect_scale(root):
    env = os.environ.get("ZGATE_SCALE") or os.environ.get("ZVPN_SCALE")
    if env:
        try:
            s = float(env)
            root.tk.call("tk", "scaling", s * 96 / 72)
            return s
        except ValueError:
            pass
    try:
        return root.winfo_fpixels("1i") / 96.0
    except Exception:
        return 1.0


def load_cfg():
    cfg = json.loads(json.dumps(DEFAULTS))
    try:
        with open(CFG_FILE, "r", encoding="utf-8") as f:
            cfg.update(json.load(f))
    except Exception:
        pass
    if cfg.get("theme") not in THEMES:
        cfg["theme"] = "dark"
    return cfg


def fmt_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0


def is_url(s):
    return s.lower().startswith(("http://", "https://"))


class App:
    def __init__(self, root):
        self.root = root
        theme.set_scale(detect_scale(root))
        self.S = theme.SCALE
        self.GH, self.CH, self.GAP, self.IH = px(58), px(50), px(6), px(34)
        self.cfg = load_cfg()
        self.th = THEMES[self.cfg["theme"]]
        self.native = bool(self.cfg["native_frame"])
        self.q = queue.Queue()
        self.core = Core(self.log)
        self.lock = threading.RLock()
        self.info_cache, self.pings = {}, {}
        if self.cfg.get("interval") == 15:
            self.cfg["interval"] = 10
        self.state = "off"                 # off | busy | on
        self._was_hidden, self._fading, self._fade_gen = False, False, 0
        self.hot, self.api_port, self.pool, self.tag_n, self.retired = False, 0, {}, 1, []
        self.active_tag, self.hist, self.rot, self.better = "srv-0", {}, 0, (None, 0)
        self.last_switch, self.scan_note = 0.0, ""
        self.conn = None                   # (gid, link)
        self.t0 = 0
        self.mon_stop = None
        self.proxy_set = False
        self.cur_ping = None
        self.next_check = 0
        self.checking = self.switching = False
        self.sel = None
        self.page = "main"
        self.anim = 0.0
        self.toast_text = ""
        self.events = collections.deque(maxlen=200)
        self.full_log = collections.deque(maxlen=500)
        self.down_hist = collections.deque([0.0] * 60, maxlen=60)
        self.up_hist = collections.deque([0.0] * 60, maxlen=60)
        self.down_rate = self.up_rate = 0.0
        self.open_groups = {g["id"] for g in self.cfg["groups"]}
        self.last = psutil.net_io_counters()
        self.last_t = time.time()
        self.base_recv, self.base_sent = self.last.bytes_recv, self.last.bytes_sent
        self.maximized = False
        self.normal_geo = None
        self._minimized = False
        self._resizing = False
        self._rd = None
        self._lc = {}
        self._hero_imgs = []
        self._ring_img = None
        self.checked = set()
        self.test_prog = {}
        self._test_ui = False
        self._layout, self._drawn, self._lc = [], None, {}
        self._ring_key = None
        self._ring_sync = 0.0
        self.ring_c = None
        self.hero = self.lc = self.logc = self.toast_lbl = self.log_box = None
        self.search = tk.StringVar()
        self.search.trace_add("write", lambda *a: self.render_list())

        root.title("ZGate")
        ax, ay, aw, ah = self.work_area()
        w, h = min(px(1040), aw - px(40)), min(px(680), ah - px(40))
        root.geometry("%dx%d+%d+%d" % (w, h, ax + (aw - w) // 2, ay + (ah - h) // 3))
        root.minsize(min(px(MIN_W), w), min(px(MIN_H), h))
        try:
            base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
            root.iconbitmap(os.path.join(base, "zvpn.ico"))
        except Exception:
            pass

        self.make_fonts()
        s = self.cfg.get("selected") or {}
        if s.get("gid") and self.find_group(s["gid"]) and s.get("link"):
            self.sel = (s["gid"], s["link"])

        if not self.native:
            root.overrideredirect(True)
            root.bind("<Map>", self.on_map)
            root.bind("<Motion>", self.edge_motion, add="+")
            root.bind("<ButtonPress-1>", self.edge_press, add="+")
            root.bind("<B1-Motion>", self.edge_drag, add="+")
            root.bind("<ButtonRelease-1>", self.edge_release, add="+")
            root.after(80, lambda: self.fix_taskbar(True))

        self.build_shell()
        self.fix_clipboard_keys()
        self.start_tray()
        self.pump()
        self.tick()
        root.bind("<Unmap>", self.on_unmap, add="+")
        root.bind("<Map>", self.on_map_fade, add="+")
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._alpha(0.0)
        root.after(120, lambda: self.fade(0.0, 1.0, 220))
        atexit.register(self.cleanup)
        if not self.cfg["groups"]:
            self.toast("Click + Add to import a subscription or config links.")
        self._fetching = set()
        self.root.after(3000, self.sub_tick)

    # ---------------- fonts / helpers ----------------
    def make_fonts(self):
        fam = "Segoe UI"
        self.f = {
            "title": tkfont.Font(family=fam, size=17, weight="bold"),
            "h": tkfont.Font(family=fam, size=12, weight="bold"),
            "body": tkfont.Font(family=fam, size=10),
            "bold": tkfont.Font(family=fam, size=10, weight="bold"),
            "small": tkfont.Font(family=fam, size=9),
            "tiny": tkfont.Font(family=fam, size=8, weight="bold"),
            "mono": tkfont.Font(family="Consolas", size=9),
        }

    def post(self, fn, *a):
        self.q.put((fn, a))

    def pump(self):
        try:
            while True:
                fn, a = self.q.get_nowait()
                try:
                    fn(*a)
                except tk.TclError:
                    pass
        except queue.Empty:
            pass
        self.root.after(100, self.pump)

    def log(self, msg):
        self.post(self._add_log, msg, None)

    def event(self, msg, level="info"):
        self.post(self._add_log, msg, level)

    def _add_log(self, msg, level):
        self.full_log.append("[%s] %s" % (time.strftime("%H:%M:%S"), msg))
        if level:
            self.events.append((time.strftime("%H:%M"), msg, level))
            self.draw_events()
        if self.log_box is not None and self.log_box.winfo_exists():
            self.log_box.configure(state="normal")
            self.log_box.insert("end", self.full_log[-1] + "\n")
            self.log_box.see("end")
            self.log_box.configure(state="disabled")

    def toast(self, msg):
        self.post(self._toast_ui, msg)

    def _toast_ui(self, msg):
        self.toast_text = msg
        if self.toast_lbl is not None and self.toast_lbl.winfo_exists():
            self.toast_lbl.configure(text=msg)
        self.root.after(8000, lambda: self._toast_clear(msg))

    def _toast_clear(self, msg):
        if self.toast_text == msg:
            self.toast_text = ""
            if self.toast_lbl is not None and self.toast_lbl.winfo_exists():
                self.toast_lbl.configure(text="")

    def save(self):
        try:
            with open(CFG_FILE, "w", encoding="utf-8") as f:
                json.dump(self.cfg, f, ensure_ascii=False, indent=1)
        except Exception:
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

    def is_real(self, link):
        info = self.get_info(link)
        return bool(info) and not info.get("info")

    def ports(self):
        return int(self.cfg["socks_port"]), int(self.cfg["http_port"])

    # ---------------- frameless window ----------------
    def fix_taskbar(self, flash=False):
        if not IS_WIN or self.native:
            return
        try:
            import ctypes
            user32 = ctypes.windll.user32
            hwnd = user32.GetParent(self.root.winfo_id())
            st = user32.GetWindowLongW(hwnd, -20)
            st = (st & ~0x80) | 0x40000          # drop TOOLWINDOW, add APPWINDOW
            user32.SetWindowLongW(hwnd, -20, st)
            # WS_MINIMIZEBOX | WS_SYSMENU: lets the taskbar button minimise / restore the frameless window
            sty = user32.GetWindowLongW(hwnd, -16)
            user32.SetWindowLongW(hwnd, -16, sty | 0x20000 | 0x80000)
            user32.SetWindowPos(hwnd, 0, 0, 0, 0, 0, 0x37)
            self._style_ok = True
            self.set_window_icons(hwnd)
            if flash:
                self.root.withdraw()
                self.root.after(10, self.root.deiconify)
        except Exception:
            pass

    # ---- fade: the whole window appears / disappears at once ----
    def _alpha(self, v):
        try:
            self.root.attributes("-alpha", v)
        except tk.TclError:
            pass

    def fade(self, start, end, ms, done=None):
        self._fade_gen = getattr(self, "_fade_gen", 0) + 1
        gen = self._fade_gen
        steps = max(1, ms // 16)
        self._fading = True

        def step(i=0):
            if gen != self._fade_gen:
                return
            v = start + (end - start) * min(1.0, (i + 1) / steps)
            self._alpha(v)
            if i + 1 < steps:
                self.root.after(16, step, i + 1)
            else:
                self._fading = False
                if done:
                    done()
        step()

    def on_unmap(self, e):
        if e.widget is self.root:
            self._was_hidden = True

    def on_map_fade(self, e):
        if e.widget is self.root and getattr(self, "_was_hidden", False):
            self._was_hidden = False
            self._alpha(0.0)
            self.root.update_idletasks()
            self.root.after(30, lambda: self.fade(0.0, 1.0, 160))

    def set_window_icons(self, hwnd=None):
        """Give Windows sharp icons for the title/taskbar at the current DPI (iconbitmap alone is blurry)."""
        if not IS_WIN:
            return
        try:
            import ctypes
            user32 = ctypes.windll.user32
            if hwnd is None:
                hwnd = user32.GetParent(self.root.winfo_id())
            base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
            path = os.path.join(base, "zvpn.ico")
            big, small = px(32), px(16)
            try:
                dpi = int(self.S * 96)
                big = user32.GetSystemMetricsForDpi(11, dpi)
                small = user32.GetSystemMetricsForDpi(49, dpi)
            except Exception:
                pass
            for kind, size in ((1, big), (0, small)):
                h = user32.LoadImageW(None, path, 1, size, size, 0x10)
                if h:
                    user32.SendMessageW(hwnd, 0x80, kind, h)
        except Exception:
            pass

    def minimize(self):
        if self.native:
            self.root.iconify()
            return
        self.fade(1.0, 0.0, 110, self._minimize_now)

    def _minimize_now(self):
        if IS_WIN and getattr(self, "_style_ok", False):
            try:
                import ctypes
                ctypes.windll.user32.ShowWindow(ctypes.windll.user32.GetParent(self.root.winfo_id()), 6)
                self._was_hidden = True
                return
            except Exception:
                pass
        self._minimized = True
        self.root.overrideredirect(False)
        self.root.iconify()

    def on_map(self, e):
        if e.widget is self.root and self._minimized and self.root.state() == "normal":
            self._minimized = False
            self.root.after(40, self._reframe)

    def _reframe(self):
        self.root.overrideredirect(True)
        self.fix_taskbar(False)
        self.root.lift()

    def work_area(self):
        if IS_WIN:
            try:
                import ctypes
                from ctypes import wintypes
                r = wintypes.RECT()
                ctypes.windll.user32.SystemParametersInfoW(48, 0, ctypes.byref(r), 0)
                return r.left, r.top, r.right - r.left, r.bottom - r.top
            except Exception:
                pass
        return 0, 0, self.root.winfo_screenwidth(), self.root.winfo_screenheight()

    def toggle_max(self):
        r = self.root
        if self.maximized:
            if self.normal_geo:
                r.geometry("%dx%d+%d+%d" % self.normal_geo)
            self.maximized = False
        else:
            self.normal_geo = (r.winfo_width(), r.winfo_height(), r.winfo_x(), r.winfo_y())
            x, y, w, h = self.work_area()
            r.geometry("%dx%d+%d+%d" % (w, h, x, y))
            self.maximized = True
        if getattr(self, "btn_max", None) is not None:
            self.btn_max.set_kind("restore" if self.maximized else "max")

    def drag_start(self, e):
        self._dx = e.x_root - self.root.winfo_x()
        self._dy = e.y_root - self.root.winfo_y()

    def drag_move(self, e):
        if self.maximized or self._resizing or self.native:
            return
        self.root.geometry("+%d+%d" % (e.x_root - self._dx, e.y_root - self._dy))

    def edge_at(self, e):
        r = self.root
        x, y = e.x_root - r.winfo_rootx(), e.y_root - r.winfo_rooty()
        w, h, m = r.winfo_width(), r.winfo_height(), px(6)
        d = ("t" if y < m else "b" if y >= h - m else "") + ("l" if x < m else "r" if x >= w - m else "")
        return d if not self.maximized else ""

    def edge_motion(self, e):
        if self._resizing:
            return
        cur = {"l": "sb_h_double_arrow", "r": "sb_h_double_arrow", "t": "sb_v_double_arrow",
               "b": "sb_v_double_arrow", "tl": "size_nw_se", "br": "size_nw_se",
               "tr": "size_ne_sw", "bl": "size_ne_sw"}.get(self.edge_at(e), "")
        try:
            self.root.configure(cursor=cur)
        except tk.TclError:
            pass

    def edge_press(self, e):
        d = self.edge_at(e)
        if d:
            r = self.root
            self._resizing = d
            self._rs = (e.x_root, e.y_root, r.winfo_width(), r.winfo_height(), r.winfo_x(), r.winfo_y())

    def edge_drag(self, e):
        if not self._resizing:
            return
        x0, y0, w0, h0, ox, oy = self._rs
        dx, dy, d = e.x_root - x0, e.y_root - y0, self._resizing
        minw, minh = self.root.minsize()
        w, h, x, y = w0, h0, ox, oy
        if "r" in d:
            w = max(minw, w0 + dx)
        if "b" in d:
            h = max(minh, h0 + dy)
        if "l" in d:
            w = max(minw, w0 - dx)
            x = ox + (w0 - w)
        if "t" in d:
            h = max(minh, h0 - dy)
            y = oy + (h0 - h)
        self.root.geometry("%dx%d+%d+%d" % (w, h, x, y))

    def edge_release(self, e):
        self._resizing = False

    # ---------------- shell / pages ----------------
    def apply_ttk(self):
        th = self.th
        st = ttk.Style()
        st.theme_use("clam")
        st.layout("Z.Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {
            "sticky": "ns", "children": [("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
        st.configure("Z.Vertical.TScrollbar", background=th["border"], troughcolor=th["bg"],
                     bordercolor=th["bg"], lightcolor=th["border"], darkcolor=th["border"],
                     gripcount=0, arrowsize=px(9))
        st.map("Z.Vertical.TScrollbar", background=[("active", th["faint"])])

    def build_shell(self):
        th = self.th
        self.apply_ttk()
        if hasattr(self, "shell"):
            self.shell.destroy()
        self.hero = self.lc = self.logc = self.toast_lbl = self.log_box = None
        self.root.configure(bg=th["bg"], highlightthickness=0 if self.native else 1,
                            highlightbackground=th["border"], highlightcolor=th["border"])
        self.shell = tk.Frame(self.root, bg=th["bg"])
        self.shell.pack(fill="both", expand=True)
        self.build_titlebar()
        self.body = tk.Frame(self.shell, bg=th["bg"])
        self.body.pack(fill="both", expand=True)
        self.set_page(self.page)

    def build_titlebar(self):
        th, f = self.th, self.f
        tb = tk.Frame(self.shell, bg=th["bg"], height=px(42))
        tb.pack(fill="x")
        tb.pack_propagate(False)
        logo = tk.Canvas(tb, width=px(34), height=px(34), bg=th["bg"], highlightthickness=0)
        logo.pack(side="left", padx=(px(14), px(6)), pady=px(4))
        try:
            base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
            self._logo = gfx.app_icon(os.path.join(base, "zvpn.ico"), px(28))
        except Exception:
            self._logo = gfx.logo(px(30), th["accent"], th["text"])
        logo.create_image(px(17), px(17), image=self._logo)
        title = tk.Label(tb, text="ZGate", font=f["h"], bg=th["bg"], fg=th["text"])
        title.pack(side="left")
        if not self.native:
            for w in (tb, logo, title):
                w.bind("<ButtonPress-1>", self.drag_start)
                w.bind("<B1-Motion>", self.drag_move)
                w.bind("<Double-Button-1>", lambda e: self.toggle_max())
            IconBtn(tb, "close", th, self.on_close).pack(side="right")
            self.btn_max = IconBtn(tb, "restore" if self.maximized else "max", th, self.toggle_max)
            self.btn_max.pack(side="right")
            IconBtn(tb, "min", th, self.minimize).pack(side="right")
            tk.Frame(tb, width=px(8), bg=th["bg"]).pack(side="right")
        self.btn_gear = IconBtn(tb, "gear", th, self.toggle_settings, w=40)
        self.btn_gear.pack(side="right", padx=px(2))
        self.btn_add = RBtn(tb, "+  Add", self.show_import_menu, th, "accent", h=28, font=f["bold"])
        self.btn_add.pack(side="right", padx=px(8))

    def set_page(self, name):
        self.page = name
        for w in self.body.winfo_children():
            w.destroy()
        self.hero = self.lc = self.logc = self.toast_lbl = self.log_box = None
        self.ring_c = None
        if name == "settings":
            self.build_settings()
        else:
            self.build_main()
        self.root.after(30, self.queue_redraw)

    def toggle_settings(self):
        if self.page == "settings":
            self.read_entries(silent=True)
            self.save()
        self.set_page("main" if self.page == "settings" else "settings")

    def rebuild(self):
        self.read_entries(silent=True)
        self.build_shell()

    def queue_redraw(self, *_):
        if self._rd is None:
            self._rd = self.root.after(40, self._do_redraw)

    def _do_redraw(self):
        self._rd = None
        self.draw_hero()
        self.render_list()
        self.draw_events()

    # ---------------- main page ----------------
    def build_main(self):
        th, f = self.th, self.f
        b = self.body
        self.hero = tk.Canvas(b, width=px(330), bg=th["bg"], highlightthickness=0)
        self.hero.pack(side="left", fill="y", padx=(px(10), 0), pady=(0, px(12)))
        self.hero.bind("<Button-1>", self.on_hero_click)
        self.hero.bind("<Motion>", self.on_hero_motion)
        self.hero.bind("<Configure>", self.queue_redraw)

        right = tk.Frame(b, bg=th["bg"])
        right.pack(side="left", fill="both", expand=True, padx=(px(8), px(16)), pady=(0, px(12)))
        hdr = tk.Frame(right, bg=th["bg"])
        hdr.pack(fill="x", pady=(0, px(2)))
        tk.Label(hdr, text="Servers", font=f["title"], bg=th["bg"], fg=th["text"]).pack(side="left")
        RBtn(hdr, "Update", self.update_all, th, "ghost", h=28, font=f["body"]).pack(side="right")
        sb = tk.Frame(hdr, bg=th["border"], padx=1, pady=1)
        sb.pack(side="right", padx=(0, px(4)))
        tk.Entry(sb, textvariable=self.search, bg=th["panel"], fg=th["text"], insertbackground=th["text"],
                 relief="flat", bd=0, highlightthickness=0, font=f["body"], width=16).pack(ipady=px(4), ipadx=px(6))
        self.toast_lbl = tk.Label(right, text=self.toast_text, font=f["small"], bg=th["bg"],
                                  fg=th["accent_text"], anchor="w")
        self.toast_lbl.pack(fill="x", pady=(0, px(4)))

        self.logc = tk.Canvas(right, height=px(96), bg=th["bg"], highlightthickness=0)
        self.logc.pack(side="bottom", fill="x", pady=(px(8), 0))
        self.logc.bind("<Configure>", self.queue_redraw)
        lf = tk.Frame(right, bg=th["bg"])
        lf.pack(fill="both", expand=True)
        sbar = ttk.Scrollbar(lf, orient="vertical", style="Z.Vertical.TScrollbar")
        sbar.pack(side="right", fill="y")
        self.lc = tk.Canvas(lf, bg=th["bg"], highlightthickness=0, yscrollcommand=lambda a, b: (sbar.set(a, b), self.root.after_idle(self.draw_visible)))
        self.lc.pack(side="left", fill="both", expand=True)
        sbar.configure(command=self.lc.yview)
        self.lc.bind("<Configure>", self.queue_redraw)
        self.lc.bind("<Enter>", lambda e: self._wheel(True))
        self.lc.bind("<Leave>", lambda e: self._wheel(False))

    def _wheel(self, on):
        if on:
            self.root.bind_all("<MouseWheel>", self.on_wheel)
            self.root.bind_all("<Button-4>", lambda e: self.lc.yview_scroll(-3, "units"))
            self.root.bind_all("<Button-5>", lambda e: self.lc.yview_scroll(3, "units"))
        else:
            for s in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                self.root.unbind_all(s)

    def on_wheel(self, e):
        if self.lc is not None and self.lc.winfo_exists():
            self.lc.yview_scroll(int(-e.delta / 120 * 3), "units")

    # ---- hero (ring, status, traffic) ----
    def chip_text(self):
        if self.state == "busy":
            return "Starting core...", self.th["warn"]
        if self.state == "on":
            if self.switching:
                return "Switching server...", self.th["warn"]
            if self.checking:
                return (self.scan_note or "Checking connection..."), self.th["warn"]
            if self.cfg["auto_switch"]:
                n = max(0, int(self.next_check - time.time()))
                return "Smart pilot  ·  next scan in %d s" % n, self.th["ok"]
            return "Failover off", self.th["faint"]
        return ("Failover standby" if self.cfg["auto_switch"] else "Failover off"), self.th["faint"]

    def draw_ring(self):
        c = self.hero
        if c is None or not c.winfo_exists() or self.ring_c is None:
            return
        th, st = self.th, self.state
        on = st == "on"
        col = {"off": th["ring_off"], "busy": th["warn"], "on": th["accent"]}[st]
        edge = mix(th["accent"], th["bg"], .28) if on else th["border"]
        args = (self.S, 0, col, edge, th["panel"], th["accent"] if on else th["border"],
                th["text"] if on else th["faint"])
        if self._ring_key != args:
            self._ring_img, self._ring_key = gfx.ring(*args), args       # static, drawn once per look
        c.delete("ring")
        c.create_image(self.ring_c[0], self.ring_c[1], image=self._ring_img, anchor="center", tags=("ring", "power"))

    def draw_hero(self):
        c = self.hero
        if c is None or not c.winfo_exists():
            return
        th, f, st, S = self.th, self.f, self.state, self.S
        W, H = c.winfo_width(), c.winfo_height()
        if W < 80 or H < 200:
            return
        L = lambda v: v * S
        c.delete("all")
        imgs = self._hero_imgs = []
        off = max(0, (H - L(174) - L(376) - L(10)) / 2)
        cx = W / 2
        self.ring_c = (cx, off + L(160))
        on = st == "on"

        # mode pill
        label = MODE_LABEL[self.cfg["mode"]]
        pw, ph_ = f["small"].measure(label) + px(40), px(26)
        pill = gfx.rrect(pw, ph_, ph_ / 2, th["panel"], th["border"], fpx(1))
        chev = gfx.chevron("down", px(14), th["muted"])
        imgs += [pill, chev]
        c.create_image(W - px(16) - pw, off + L(6), image=pill, anchor="nw", tags="mode")
        c.create_text(W - px(16) - pw + px(14), off + L(19), text=label, anchor="w", fill=th["text"],
                      font=f["small"], tags="mode")
        c.create_image(W - px(16) - px(14), off + L(19), image=chev, anchor="center", tags="mode")

        self.draw_ring()

        # connect / disconnect button
        if st == "off":
            label, glyph, fill, fg, outline = "Connect", "power", th["accent"], th["btn_text"], None
        elif st == "busy":
            label, glyph, fill, fg, outline = "Connecting...", "power", th["panel"], th["warn"], th["border"]
        else:
            label, glyph, fill, fg, outline = "Disconnect", "stop", mix(th["bad"], th["bg"], .13), th["bad"], \
                mix(th["bad"], th["bg"], .45)
        bw, bh = px(176), px(38)
        bimg = gfx.rrect(bw, bh, bh / 2, fill, outline, fpx(1.2) if outline else 0)
        gimg = gfx.glyph(glyph, px(16), fg)
        imgs += [bimg, gimg]
        by = off + L(300)
        c.create_image(cx, by, image=bimg, anchor="center", tags="power")
        tw = f["bold"].measure(label)
        gx = cx - (tw + px(26)) / 2
        c.create_image(gx + px(8), by, image=gimg, anchor="center", tags="power")
        c.create_text(gx + px(26), by, text=label, anchor="w", fill=fg, font=f["bold"], tags="power")
        if on:
            t = int(time.time() - self.t0)
            info = self.get_info(self.conn[1]) if self.conn else None
            name = ellipsize(info["name"] if info else "", f["small"], W - px(150))
            sub = "%02d:%02d:%02d" % (t // 3600, t // 60 % 60, t % 60)
            if name:
                sub += "  ·  " + name
            if self.cur_ping is not None:
                sub += "  ·  %d ms" % self.cur_ping
        elif st == "busy":
            sub = "Opening a secure tunnel"
        else:
            info = self.get_info(self.sel[1]) if self.sel else None
            sub = ellipsize(info["name"], f["small"], W - px(40)) if info else "Add a server with  +  to begin"
        c.create_text(cx, off + L(334), text=sub, fill=th["muted"] if st != "on" else th["text"], font=f["small"])

        # failover chip
        txt, dotc = self.chip_text()
        cw, chh = f["small"].measure(txt) + px(46), px(26)
        chip = gfx.rrect(cw, chh, chh / 2, th["accent_bg"] if on else th["panel"])
        dt = gfx.dot(px(8), dotc)
        imgs += [chip, dt]
        c.create_image(cx - cw / 2, off + L(348), image=chip, anchor="nw")
        c.create_image(cx - cw / 2 + px(18), off + L(361), image=dt, anchor="center")
        c.create_text(cx - cw / 2 + px(32), off + L(361), text=txt, anchor="w",
                      fill=th["accent_text"] if on else th["muted"], font=f["small"])

        # traffic cards
        self.spark_card(c, imgs, px(16), H - L(174), W - px(16), H - L(98), "↓ %s KB/s" % "{:,.1f}".format(self.down_rate),
                        self.last.bytes_recv - self.base_recv, self.down_hist, th["ok"])
        self.spark_card(c, imgs, px(16), H - L(90), W - px(16), H - L(14), "↑ %s KB/s" % "{:,.1f}".format(self.up_rate),
                        self.last.bytes_sent - self.base_sent, self.up_hist, th["warn"])

    def spark_card(self, c, imgs, x1, y1, x2, y2, label, total, hist, color):
        th, f = self.th, self.f
        data = list(hist)
        ph = gfx.spark(int(x2 - x1), int(y2 - y1), px(12), th["panel"], color, mix(color, th["panel"], .16),
                       data, max(max(data), 8.0), self.S)
        imgs.append(ph)
        c.create_image(x1, y1, image=ph, anchor="nw")
        c.create_text(x1 + px(14), y1 + px(18), text=label, anchor="w", fill=color, font=f["bold"])
        c.create_text(x2 - px(14), y1 + px(18), text="total {:,.1f} KB".format(total / 1024.0), anchor="e",
                      fill=th["muted"], font=f["small"])

    def _near_ring(self, e):
        if self.ring_c is None:
            return False
        return (e.x - self.ring_c[0]) ** 2 + (e.y - self.ring_c[1]) ** 2 <= (100 * self.S) ** 2

    def on_hero_motion(self, e):
        c = self.hero
        tags = [t for i in c.find_overlapping(e.x, e.y, e.x, e.y) for t in c.gettags(i)]
        c.configure(cursor="hand2" if ("mode" in tags or "power" in tags) else "")

    def on_hero_click(self, e):
        c = self.hero
        tags = [t for i in c.find_overlapping(e.x, e.y, e.x, e.y) for t in c.gettags(i)]
        if "mode" in tags:
            items = [(MODE_LABEL[k], lambda k=k: self.set_mode(k)) for k in ("system", "proxy")]
            Popup(self.root, self.th, items, e.x_root - px(120), e.y_root + px(14), self.f["body"],
                  checked=MODE_LABEL[self.cfg["mode"]])
            return
        if "power" in tags:
            self.on_power()

    def set_mode(self, k):
        self.cfg["mode"] = k
        self.save()
        self.draw_hero()
        if self.state == "on":
            self.toast("Reconnect to apply the new mode.")

    # ---- failover log card ----
    def draw_events(self):
        c = self.logc
        if c is None or not c.winfo_exists():
            return
        th, f = self.th, self.f
        W, H = c.winfo_width(), c.winfo_height()
        if W < 60:
            return
        c.delete("all")
        self._ev_img = gfx.rrect(W - 4, H - 4, px(12), th["panel"])
        c.create_image(2, 2, image=self._ev_img, anchor="nw")
        c.create_text(px(16), px(20), text="FAILOVER LOG", anchor="w", fill=th["faint"], font=f["tiny"])
        ev = list(self.events)[-3:]
        if not ev:
            c.create_text(px(16), px(52), text="No events yet. Connect to a server to arm automatic failover.",
                          anchor="w", fill=th["muted"], font=f["small"])
            return
        colors = {"warn": th["warn"], "ok": th["accent_text"], "info": th["muted"]}
        for i, (t, msg, lvl) in enumerate(ev):
            y = px(42) + i * px(18)
            c.create_text(px(16), y, text=t, anchor="w", fill=th["faint"], font=f["mono"])
            c.create_text(px(62), y, text=ellipsize(msg, f["small"], W - px(90)), anchor="w",
                          fill=colors.get(lvl, th["muted"]), font=f["small"])

    # ---- server list ----
    def lget(self, key, make):
        v = self._lc.get(key)
        if v is None:
            v = self._lc[key] = make()
        return v

    def next_in_line(self):
        if self.state != "on" or not self.conn:
            return None
        g = self.find_group(self.conn[0])
        best = None
        for l in (g["links"] if g else []):
            ms = self.pings.get(l)
            if l != self.conn[1] and ms is not None and ms >= 0 and (best is None or ms < self.pings[best]):
                best = l
        return best

    def meta_text(self, g):
        if g["id"] in self.test_prog:
            d, t = self.test_prog[g["id"]]
            return "Testing  %d / %d ..." % (min(d, t), t)
        if g.get("free"):
            real = [l for l in g["links"] if self.is_real(l)]
            alive = sum(1 for l in real if self.pings.get(l) is not None and self.pings[l] >= 0)
            dead = sum(1 for l in real if self.pings.get(l) is not None and self.pings[l] < 0)
            parts = ["%d configs" % len(real)]
            if alive or dead:
                parts += ["%d alive" % alive, "%d dead" % dead]
            return "  ·  ".join(parts)
        parts = []
        if g.get("total"):
            parts.append("%s of %s" % (fmt_bytes(g.get("used", 0)), fmt_bytes(g["total"])))
        if g.get("expire"):
            parts.append("until " + datetime.fromtimestamp(g["expire"]).strftime("%d.%m.%Y"))
        return "  ·  ".join(parts) or "%d server%s" % ((lambda n: (n, "" if n == 1 else "s"))(sum(1 for l in g["links"] if self.is_real(l))))

    def render_list(self):
        c = self.lc
        if c is None or not c.winfo_exists():
            return
        W = c.winfo_width()
        if W < 80:
            return
        th, f = self.th, self.f
        top = c.canvasy(0)
        c.delete("all")
        self._lc = {}
        self._layout, self._drawn = [], None
        if not self.cfg["groups"]:
            c.create_text(W / 2, px(90), text="No servers yet", font=f["h"], fill=th["text"])
            c.create_text(W / 2, px(124), text="Press  + Add  to import a subscription URL,\nclipboard, QR code or config links.",
                          fill=th["muted"], font=f["body"], justify="center")
            c.configure(scrollregion=(0, 0, W, c.winfo_height()))
            return
        flt = self.search.get().strip().lower()
        nxt = self.next_in_line()
        y, n = px(4), 0
        lay = self._layout
        for g in self.cfg["groups"]:
            rows = []
            for link in g["links"]:
                info = self.get_info(link)
                name = info["name"] if info else "(invalid link)"
                if flt and flt not in name.lower():
                    continue
                rows.append((link, info, name))
            if flt and not rows:
                continue
            opened = g["id"] in self.open_groups or bool(flt)
            real = sum(1 for l in g["links"] if self.is_real(l))
            lay.append((y, self.GH, "g", (g, opened, n, real)))
            n += 1
            y += self.GH + px(4)
            if opened:
                for link, info, name in rows:
                    if info and info.get("info"):
                        lay.append((y, self.IH, "i", (name,)))
                        y += self.IH + px(2)
                    else:
                        lay.append((y, self.CH, "c", (g, link, info, name, n, link == nxt)))
                        y += self.CH + self.GAP
                    n += 1
            y += px(8)
        total = max(y, c.winfo_height())
        c.configure(scrollregion=(0, 0, W, total))
        self._W = W
        c.yview_moveto(min(top, max(0, total - c.winfo_height())) / float(total))
        self.draw_visible(True)

    def draw_visible(self, force=False):
        """Only the rows near the viewport are drawn, so lists of hundreds of configs stay fast."""
        c = self.lc
        if c is None or not c.winfo_exists() or not self._layout:
            return
        top = c.canvasy(0)
        bot = top + c.winfo_height()
        if not force and self._drawn and self._drawn[0] <= top and bot <= self._drawn[1]:
            return
        margin = c.winfo_height()
        lo, hi = top - margin, bot + margin
        c.delete("all")
        W = self._W
        for y, h, kind, p in self._layout:
            if y + h < lo:
                continue
            if y > hi:
                break
            if kind == "g":
                g, opened, n, real = p
                self.draw_group(c, W, y, g, opened, n, real)
            elif kind == "i":
                self.draw_info(c, W, y, p[0])
            else:
                g, link, info, name, n, nx = p
                self.draw_card(c, W, y, g["id"], link, info, name, n, nx, bool(g.get("free")))
        self._drawn = (lo, hi)

    def pill(self, c, x_right, cy, label, kind, cmd, check=None):
        """Small rounded button on the canvas; returns its left edge."""
        th, f = self.th, self.f
        h = px(24)
        pad = px(11)
        cw = (px(20) if check is not None else 0)
        w = f["small"].measure(label) + 2 * pad + cw
        if kind == "bad":
            fill, fg, outline = mix(th["bad"], th["bg"], .14), th["bad"], None
        elif kind == "ghost":
            fill, fg, outline = th["panel"], th["text"], th["border"]
        else:
            fill, fg, outline = th["accent_bg"], th["accent_text"], None
        x1 = x_right - w
        tag = "p%d_%d" % (int(x1), int(cy))
        ph = self.lget(("pill", w, h, fill, outline),
                       lambda: gfx.rrect(w, h, h / 2, fill, outline, fpx(1) if outline else 0))
        c.create_image(x1, cy - h / 2, image=ph, anchor="nw", tags=tag)
        tx = x1 + pad
        if check is not None:
            ck = self.lget(("ck", px(14), check, th["accent"]),
                           lambda: gfx.check(px(14), check, th["accent"], th["faint"], th["btn_text"]))
            c.create_image(tx, cy, image=ck, anchor="w", tags=tag)
            tx += cw
        c.create_text(tx, cy, text=label, anchor="w", fill=fg, font=f["small"], tags=tag)
        c.tag_bind(tag, "<Button-1>", lambda e: cmd())
        c.tag_bind(tag, "<Enter>", lambda e: c.configure(cursor="hand2"))
        c.tag_bind(tag, "<Leave>", lambda e: c.configure(cursor=""))
        return x1

    def draw_group(self, c, W, y, g, opened, n, count):
        th, f = self.th, self.f
        tag = "r%d" % n
        x2 = W - px(8)
        GH = self.GH
        c.create_rectangle(2, y, x2, y + GH, fill=th["bg"], outline="", tags=tag)
        cx, cy = px(30), y + GH / 2
        total = g.get("total") or 0
        d = px(26)
        if total and not g.get("free"):
            frac = min(1.0, g.get("used", 0) / float(total))
            col = th["accent"] if frac < .8 else th["warn"] if frac < .95 else th["bad"]
            ph = self.lget(("use", d, round(frac, 3), col, th["border"]),
                           lambda: gfx.usage(d, frac, th["border"], col, px(4)))
        else:
            ph = self.lget(("dot", px(12), th["accent"]), lambda: gfx.dot(px(12), th["accent"]))
        c.create_image(cx, cy, image=ph, anchor="center", tags=tag)
        kind = "down" if opened else "right"
        chev = self.lget(("chev", kind, th["muted"]), lambda: gfx.chevron(kind, px(14), th["muted"]))
        c.create_image(x2 - px(16), cy, image=chev, anchor="center", tags=tag)
        # right-hand buttons
        edge = x2 - px(32)
        if not g.get("free"):
            txt = "%d server%s" % (count, "" if count == 1 else "s")
            c.create_text(edge, cy, text=txt, anchor="e", fill=th["faint"], font=f["small"], tags=tag)
            edge -= f["small"].measure(txt) + px(10)
        busy = g["id"] in self.test_prog
        edge = self.pill(c, edge, cy, "Testing…" if busy else "Test", "soft", lambda g=g: self.test_group(g)) - px(8)
        if g.get("free"):
            real = [l for l in g["links"] if self.is_real(l)]
            dead = {(g["id"], l) for l in real if self.pings.get(l) is not None and self.pings[l] < 0}
            picked = [k for k in self.checked if k[0] == g["id"]]
            if picked:
                edge = self.pill(c, edge, cy, "Delete %d" % len(picked), "bad",
                                 lambda g=g: self.delete_checked(g)) - px(8)
            allon = bool(dead) and dead <= self.checked
            edge = self.pill(c, edge, cy, "Dead %d" % len(dead), "ghost", lambda g=g: self.toggle_dead(g),
                             check=allon) - px(8)
        mw = edge - px(56) - px(6)
        c.create_text(px(56), y + px(20), text=ellipsize(g["name"], f["h"], mw), anchor="w",
                      fill=th["text"], font=f["h"], tags=tag)
        c.create_text(px(56), y + px(40), text=ellipsize(self.meta_text(g), f["small"], mw),
                      anchor="w", fill=th["muted"], font=f["small"], tags=tag)
        c.tag_bind(tag, "<Button-1>", lambda e, gid=g["id"]: self.toggle_group(gid))
        c.tag_bind(tag, "<Button-3>", lambda e, g=g: self.group_menu(e, g))

    def toggle_group(self, gid):
        (self.open_groups.discard if gid in self.open_groups else self.open_groups.add)(gid)
        self.render_list()

    def draw_info(self, c, W, y, name):
        th, f = self.th, self.f
        x1 = px(12)
        ph = self.lget(("dot", px(6), th["faint"]), lambda: gfx.dot(px(6), th["faint"]))
        c.create_image(x1 + px(18), y + self.IH / 2, image=ph, anchor="center")
        c.create_text(x1 + px(34), y + self.IH / 2, text=ellipsize(name, f["small"], W - x1 - px(60)), anchor="w",
                      fill=th["muted"], font=f["small"])

    def draw_card(self, c, W, y, gid, link, info, name, n, is_next, free=False):
        th, f = self.th, self.f
        tag = "r%d" % n
        x1, x2 = px(12), W - px(8)
        w, h = x2 - x1, self.CH
        active = self.state == "on" and self.conn == (gid, link)
        selected = self.sel == (gid, link)
        fill = th["accent_bg"] if active else th["panel"]
        outline = th["accent"] if active else (mix(th["accent"], th["panel"], .55) if selected else None)
        ow = fpx(1.5) if outline else 0
        ph = self.lget(("card", w, h, fill, outline), lambda: gfx.rrect(w, h, px(11), fill, outline, ow))
        iid = c.create_image(x1, y, image=ph, anchor="nw", tags=tag)
        ms = self.pings.get(link)
        if ms is None:
            dotc = th["ring_off"]
        elif ms < 0:
            dotc = th["bad"]
        else:
            dotc = th["ok"] if ms < 500 else th["warn"] if ms < 1200 else th["bad"]
        off = 0
        if free:
            off = px(26)
            on_ = (gid, link) in self.checked
            ck = self.lget(("ck", px(16), on_, th["accent"]),
                           lambda: gfx.check(px(16), on_, th["accent"], th["faint"], th["btn_text"]))
            ctag = "k%d" % n
            c.create_image(x1 + px(10), y + h / 2, image=ck, anchor="w", tags=ctag)
            c.tag_bind(ctag, "<Button-1>", lambda e, k=(gid, link): self.toggle_check(k))
        dd = px(8)
        dph = self.lget(("dot", dd, dotc), lambda: gfx.dot(dd, dotc))
        c.create_image(x1 + px(18) + off, y + h / 2, image=dph, anchor="center", tags=tag)
        c.create_text(x1 + px(34) + off, y + px(17), text=ellipsize(name, f["bold"], w - px(34) - off - px(120)), anchor="w",
                      fill=th["text"] if (active or selected or ms is None or ms >= 0) else th["faint"],
                      font=f["bold"], tags=tag)
        if active:
            sub, scol = "ACTIVE", th["accent_text"]
        elif is_next:
            sub, scol = "NEXT IN LINE", th["ok"]
        else:
            kind = " · ".join(x for x in ((info["proto"], info["net"], info["sec"]) if info else ()) if x)
            sub, scol = kind, th["faint"]
        c.create_text(x1 + px(34) + off, y + px(35), text=sub, anchor="w", fill=scol, font=f["small"], tags=tag)
        if ms is not None:
            if ms < 0:
                c.create_text(x2 - px(14), y + h / 2, text="timed out", anchor="e", fill=th["bad"], font=f["small"], tags=tag)
            else:
                c.create_text(x2 - px(14), y + px(17), text="%d ms" % ms, anchor="e", fill=th["text"], font=f["small"], tags=tag)
                bw, bh = px(84), px(6)
                bx = x2 - px(14) - bw
                track = self.lget(("bar", bw, bh, th["border"]), lambda: gfx.rrect(bw, bh, bh / 2, th["border"]))
                c.create_image(bx, y + px(31), image=track, anchor="nw", tags=tag)
                fw = max(bh, int(bw * max(.08, min(1.0, 1 - ms / 2000.0))))
                bc = th["ok"] if ms < 500 else th["warn"] if ms < 1200 else th["bad"]
                fph = self.lget(("bar", fw, bh, bc), lambda: gfx.rrect(fw, bh, bh / 2, bc))
                c.create_image(bx, y + px(31), image=fph, anchor="nw", tags=tag)

        def enter(e, iid=iid, a=active, fo=outline, ow=ow):
            if not a:
                c.itemconfigure(iid, image=self.lget(("card", w, h, th["hover"], fo),
                                                     lambda: gfx.rrect(w, h, px(11), th["hover"], fo, ow)))

        def leave(e, iid=iid, a=active, ph=ph):
            if not a:
                c.itemconfigure(iid, image=ph)

        c.tag_bind(tag, "<Enter>", enter)
        c.tag_bind(tag, "<Leave>", leave)
        c.tag_bind(tag, "<Button-1>", lambda e, k=(gid, link): self.select(k))
        c.tag_bind(tag, "<Double-Button-1>", lambda e, k=(gid, link): self.select(k, connect=True))
        c.tag_bind(tag, "<Button-3>", lambda e, k=(gid, link): self.server_menu(e, k))

    def select(self, key, connect=False):
        self.sel = key
        self.cfg["selected"] = {"gid": key[0], "link": key[1]}
        self.save()
        self.render_list()
        self.draw_hero()
        if connect:
            self.connect_selected()

    # ---- context menus ----
    def server_menu(self, e, key):
        self.select(key)
        g = self.find_group(key[0])
        link = key[1]
        items = [("Connect", self.connect_selected), ("Test ping", self.ping_selected), None,
                 ("Copy link", lambda: self.copy(link)), ("Copy JSON", self.copy_json), None,
                 ("Delete", lambda: self.delete_server(g, link), True)]
        Popup(self.root, self.th, items, e.x_root, e.y_root, self.f["body"])

    def group_menu(self, e, g):
        items = []
        if g.get("url"):
            items.append(("Update subscription", lambda: self.update_group(g)))
        items += [("Test ping", lambda: self.test_group(g)),
                  ("Sort by ping", lambda: (self.sort_group(g), self.save(), self.render_list())),
                  ("Rename", lambda: self.rename_group(g)),
                  None, ("Delete", lambda: self.delete_group(g), True)]
        Popup(self.root, self.th, items, e.x_root, e.y_root, self.f["body"])

    def copy(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)

    def delete_server(self, g, link):
        g["links"].remove(link)
        self.checked.discard((g["id"], link))
        self.save()
        self.render_list()

    def delete_group(self, g):
        if messagebox.askyesno("ZGate", "Delete '%s'?" % g["name"]):
            self.cfg["groups"].remove(g)
            if self.sel and self.sel[0] == g["id"]:
                self.sel = None
            self.save()
            self.render_list()
            self.draw_hero()

    def rename_group(self, g):
        name = self.ask_text("Rename", "New name:", initial=g["name"])
        if name:
            g["name"] = name.strip()
            self.save()
            self.render_list()

    # ---------------- settings page ----------------
    def card(self, parent, title):
        th, f = self.th, self.f
        outer = tk.Frame(parent, bg=th["panel"])
        tk.Label(outer, text=title.upper(), bg=th["panel"], fg=th["faint"], font=f["tiny"]).pack(anchor="w", padx=px(16), pady=(px(12), px(6)))
        inner = tk.Frame(outer, bg=th["panel"])
        inner.pack(fill="x", padx=px(16), pady=(0, px(14)))
        inner.columnconfigure(0, weight=1)
        return outer, inner

    def entry_row(self, inner, row, label, key):
        th, f = self.th, self.f
        tk.Label(inner, text=label, bg=th["panel"], fg=th["text"], font=f["body"], anchor="w").grid(row=row, column=0, sticky="w", pady=px(6))
        v = tk.StringVar(value=str(self.cfg[key]))
        self.ev[key] = v
        box = tk.Frame(inner, bg=th["border"], padx=1, pady=1)
        box.grid(row=row, column=1, sticky="e")
        tk.Entry(box, textvariable=v, width=8, justify="center", bg=th["panel2"], fg=th["text"],
                 insertbackground=th["text"], relief="flat", bd=0, highlightthickness=0, font=f["body"]).pack(ipady=px(3))

    def toggle_row(self, inner, row, label, key):
        th, f = self.th, self.f
        tk.Label(inner, text=label, bg=th["panel"], fg=th["text"], font=f["body"], anchor="w").grid(row=row, column=0, sticky="w", pady=px(6))
        Toggle(inner, th, self.cfg[key], lambda v, k=key: self.set_cfg(k, v), th["panel"]).grid(row=row, column=1, sticky="e")

    def set_cfg(self, key, value):
        self.cfg[key] = value
        self.save()
        if key == "native_frame":
            self.toast("Restart ZGate to apply the window frame change.")

    def build_settings(self):
        th, f = self.th, self.f
        self.ev = {}
        wrap = tk.Frame(self.body, bg=th["bg"])
        wrap.pack(fill="both", expand=True, padx=px(18), pady=(px(2), px(16)))
        head = tk.Frame(wrap, bg=th["bg"])
        head.pack(fill="x", pady=(0, px(10)))
        RBtn(head, "←  Back", self.toggle_settings, th, "ghost", h=30, font=f["body"]).pack(side="left")
        tk.Label(head, text="Settings", font=f["title"], bg=th["bg"], fg=th["text"]).pack(side="left", padx=px(14))
        RBtn(head, "Save", self.save_settings, th, "accent", h=30, font=f["bold"]).pack(side="right")
        self.toast_lbl = tk.Label(head, text=self.toast_text, font=f["small"], bg=th["bg"], fg=th["accent_text"])
        self.toast_lbl.pack(side="right", padx=px(14))

        grid = tk.Frame(wrap, bg=th["bg"])
        grid.pack(fill="x")
        grid.columnconfigure(0, weight=1, uniform="c")
        grid.columnconfigure(1, weight=1, uniform="c")

        o, i = self.card(grid, "Appearance")
        o.grid(row=0, column=0, sticky="nsew", padx=(0, px(8)), pady=(0, px(8)))
        tk.Label(i, text="Theme", bg=th["panel"], fg=th["text"], font=f["body"]).grid(row=0, column=0, sticky="w", pady=px(4))
        seg = tk.Frame(i, bg=th["panel"])
        seg.grid(row=0, column=1, sticky="e")
        for name in ("dark", "light"):
            RBtn(seg, name.capitalize(), lambda n=name: self.set_theme(n), th,
                 "soft" if self.cfg["theme"] == name else "ghost", h=28, width=76, font=f["body"],
                 bg=th["panel"]).pack(side="left", padx=px(3))

        o, i = self.card(grid, "Failover")
        o.grid(row=0, column=1, sticky="nsew", padx=(px(8), 0), pady=(0, px(8)))
        self.toggle_row(i, 0, "Smart auto-switch (always use the best server)", "auto_switch")
        self.entry_row(i, 1, "Scan the group every (seconds)", "interval")
        self.entry_row(i, 2, "Switch when faster by (%)", "gain_pct")

        o, i = self.card(grid, "Connection")
        o.grid(row=1, column=0, sticky="nsew", padx=(0, px(8)))
        self.entry_row(i, 0, "Local SOCKS port", "socks_port")
        self.entry_row(i, 1, "Local HTTP port", "http_port")
        self.toggle_row(i, 2, "Bypass proxy for .ir sites and Iranian IPs", "bypass_ir")

        o, i = self.card(grid, "Window")
        o.grid(row=1, column=1, sticky="nsew", padx=(px(8), 0))
        self.toggle_row(i, 0, "Use the standard Windows title bar", "native_frame")
        tk.Label(i, text="Needs a restart. Turn it on if the custom title bar misbehaves.", bg=th["panel"],
                 fg=th["muted"], font=f["small"], anchor="w", justify="left", wraplength=px(360)).grid(row=1, column=0, columnspan=2, sticky="w")
        self.toggle_row(i, 2, "Keep running in the tray when closed", "close_to_tray")

        foot = tk.Frame(wrap, bg=th["bg"])
        foot.pack(side="bottom", fill="x", pady=(px(10), 0))
        for txt, col, fnt in (("zeidani2027", th["accent_text"], f["small"]), ("Made by  ", th["faint"], f["small"]),
                              ("ZGate 1.0   ·   ", th["faint"], f["small"])):
            tk.Label(foot, text=txt, bg=th["bg"], fg=col, font=fnt).pack(side="right")

        lo = tk.Frame(wrap, bg=th["panel"])
        lo.pack(fill="both", expand=True, pady=(px(12), 0))
        tk.Label(lo, text="LOG", bg=th["panel"], fg=th["faint"], font=f["tiny"]).pack(anchor="w", padx=px(16), pady=(px(12), px(4)))
        self.log_box = tk.Text(lo, bg=th["panel"], fg=th["muted"], font=f["mono"], bd=0, relief="flat",
                               height=6, state="normal", highlightthickness=0)
        self.log_box.pack(fill="both", expand=True, padx=px(16), pady=(0, px(12)))
        self.log_box.insert("end", "\n".join(self.full_log) + ("\n" if self.full_log else ""))
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def read_entries(self, silent=False):
        if self.page != "settings" or not getattr(self, "ev", None):
            return True
        try:
            for k, v in self.ev.items():
                val = int(v.get())
                if k.endswith("port") and not 1 <= val <= 65535:
                    raise ValueError
                self.cfg[k] = max(1, val)
        except (ValueError, tk.TclError):
            if not silent:
                messagebox.showerror("ZGate", "Ports must be 1-65535; interval and failures must be numbers.")
            return False
        return True

    def save_settings(self):
        if self.read_entries():
            self.save()
            self.toast("Settings saved. Port changes apply on the next connect.")

    def set_theme(self, name):
        if name == self.cfg["theme"]:
            return
        self.cfg["theme"] = name
        self.th = THEMES[name]
        self.save()
        self.rebuild()

    def fix_clipboard_keys(self):
        """Ctrl+C/V/X/A also work with a non-Latin keyboard layout (e.g. Persian), and clicking a
        text field always gives it keyboard focus (needed with the frameless window)."""
        def ctrl(e):
            ev = {67: "<<Copy>>", 86: "<<Paste>>", 88: "<<Cut>>"}.get(e.keycode)
            if ev:
                e.widget.event_generate(ev)
                return "break"
            if e.keycode == 65:
                try:
                    e.widget.select_range(0, "end")
                except (tk.TclError, AttributeError):
                    e.widget.tag_add("sel", "1.0", "end")
                return "break"
        for cls in ("Entry", "Text"):
            self.root.bind_class(cls, "<Control-KeyPress>", ctrl)
            self.root.bind_class(cls, "<Button-1>", lambda e: e.widget.focus_force(), add="+")

    # ---------------- dialogs ----------------
    def ask_text(self, title, prompt, multiline=False, initial=""):
        th, f = self.th, self.f
        win = tk.Toplevel(self.root)
        win.title(title)
        win.transient(self.root)
        win.configure(bg=th["panel"])
        win.geometry("+%d+%d" % (self.root.winfo_rootx() + px(180), self.root.winfo_rooty() + px(140)))
        tk.Label(win, text=prompt, bg=th["panel"], fg=th["text"], font=f["body"], anchor="w", justify="left",
                 wraplength=px(520)).pack(fill="x", padx=px(18), pady=(px(16), px(8)))
        if multiline:
            w = tk.Text(win, width=64, height=9, font=f["mono"], bg=th["panel2"], fg=th["text"],
                        insertbackground=th["text"], relief="flat", bd=0, highlightthickness=0, padx=px(8), pady=px(6))
            w.insert("1.0", initial)
        else:
            w = tk.Entry(win, width=64, font=f["body"], bg=th["panel2"], fg=th["text"],
                         insertbackground=th["text"], relief="flat", bd=0, highlightthickness=0)
            w.insert(0, initial)
        w.pack(padx=px(18), ipady=px(4))
        result = {"v": None}

        def paste(*_):
            try:
                txt = self.root.clipboard_get()
            except tk.TclError:
                return
            if multiline:
                w.delete("1.0", "end")
                w.insert("1.0", txt.strip())
            else:
                w.delete(0, "end")
                w.insert(0, txt.strip())
            w.focus_force()

        w.bind("<Button-1>", lambda e: w.focus_force(), add="+")

        def ok(*_):
            result["v"] = w.get("1.0", "end").strip() if multiline else w.get().strip()
            win.destroy()

        bar = tk.Frame(win, bg=th["panel"])
        bar.pack(fill="x", padx=px(18), pady=px(14))
        RBtn(bar, "OK", ok, th, "accent", h=30, font=f["bold"], bg=th["panel"]).pack(side="right")
        RBtn(bar, "Cancel", win.destroy, th, "ghost", h=30, font=f["body"], bg=th["panel"]).pack(side="right", padx=px(8))
        RBtn(bar, "Paste", paste, th, "soft", h=30, font=f["body"], bg=th["panel"]).pack(side="left")
        if not multiline:
            win.bind("<Return>", ok)
        win.bind("<Escape>", lambda e: win.destroy())
        win.update_idletasks()
        win.lift()
        try:
            win.wait_visibility()
            win.grab_set()
        except tk.TclError:
            pass
        win.focus_force()
        w.focus_force()
        self.root.wait_window(win)
        return result["v"]

    # ---------------- import ----------------
    def show_import_menu(self):
        b = self.btn_add
        items = [("Subscription URL", self.imp_url), ("Import from clipboard", self.imp_clipboard),
                 ("Free configs (big list)", self.imp_free), ("QR-Code", self.imp_qr), ("Manual input", self.imp_manual), ("Copy JSON", self.copy_json)]
        Popup(self.root, self.th, items, b.winfo_rootx() + b.winfo_width(), b.winfo_rooty() + b.winfo_height() + px(6),
              self.f["body"], align_right=True)

    def imp_url(self):
        url = self.ask_text("Subscription URL", "Paste the subscription link:")
        if url:
            self.import_text(url)

    def imp_manual(self):
        txt = self.ask_text("Manual input", "Paste config links (vless://, vmess://, trojan://, ss://) "
                            "or subscription URLs, one per line:", multiline=True)
        if txt:
            self.import_text(txt)

    def imp_clipboard(self):
        try:
            txt = self.root.clipboard_get()
        except tk.TclError:
            txt = ""
        if not txt.strip():
            self.toast("Clipboard is empty.")
            return
        self.import_text(txt)

    def imp_qr(self):
        try:
            from PIL import Image, ImageGrab
            from pyzbar.pyzbar import decode
        except Exception:
            messagebox.showerror("ZGate", "QR support needs the 'pillow' and 'pyzbar' packages.")
            return
        scan_screen = messagebox.askyesnocancel(
            "QR-Code", "Yes = scan the QR code on your screen\nNo = open an image file")
        if scan_screen is None:
            return

        def work(img):
            texts = [d.data.decode("utf-8", "ignore") for d in decode(img)]
            if not texts:
                self.toast("No QR code found.")
            else:
                self.post(self.import_text, "\n".join(texts))

        if scan_screen:
            self.root.iconify() if self.native else self.minimize()
            self.root.after(700, lambda: self._grab_and(work, ImageGrab))
        else:
            path = filedialog.askopenfilename(filetypes=[("Images", "*.png *.jpg *.jpeg *.bmp *.gif"), ("All", "*.*")])
            if path:
                work(Image.open(path))

    def _grab_and(self, work, ImageGrab):
        try:
            img = ImageGrab.grab(all_screens=True)
        finally:
            self.root.deiconify()
        work(img)

    def import_text(self, text):
        urls = [t for t in text.split() if is_url(t)]
        links, skipped = extract_links(text)
        added = self.add_links(self.manual_group(), links) if links else 0
        for u in urls:
            self.toast("Fetching subscription...")
            threading.Thread(target=self.fetch_new_sub, args=(u,), daemon=True).start()
        if links or skipped:
            msg = "Added %d server(s)." % added
            if skipped:
                msg += " %d unsupported link(s) skipped (hysteria/tuic)." % skipped
            self.toast(msg)
        elif not urls:
            self.toast("No supported links found.")
        self.render_list()
        self.draw_hero()

    def manual_group(self):
        g = self.find_group("manual")
        if not g:
            g = {"id": "manual", "name": "Manual", "url": "", "links": []}
            self.cfg["groups"].append(g)
            self.open_groups.add("manual")
        return g

    def add_links(self, g, links):
        n = 0
        for l in links:
            if l not in g["links"] and self.get_info(l):
                g["links"].append(l)
                n += 1
        self.save()
        return n

    def fetch_new_sub(self, url):
        existing = next((g for g in self.cfg["groups"] if g.get("url") == url), None)
        try:
            data = fetch_subscription(url)
        except Exception as e:
            self.toast("Could not fetch subscription: %s" % e)
            return
        self.post(self.apply_sub, url, data, existing)

    def apply_sub(self, url, data, g=None):
        if not data["links"]:
            self.toast("Subscription has no supported servers.")
            return
        if not g:
            name = data["title"] or urllib.parse.urlsplit(url).hostname or "Subscription"
            g = {"id": uuid.uuid4().hex[:8], "name": name, "url": url, "links": []}
            self.cfg["groups"].append(g)
            self.open_groups.add(g["id"])
        g["links"] = data["links"]
        g.update(used=data["used"], total=data["total"], expire=data["expire"], updated=time.time())
        self.save()
        self.render_list()
        real = sum(1 for l in g["links"] if self.is_real(l))
        msg = "%s: %d servers." % (g["name"], real)
        if data["skipped"]:
            msg += " %d unsupported skipped." % data["skipped"]
        self.toast(msg)

    def update_group(self, g):
        if g.get("url"):
            threading.Thread(target=self.fetch_new_sub, args=(g["url"],), daemon=True).start()

    def update_all(self):
        n = 0
        for g in self.cfg["groups"]:
            if g.get("url"):
                self.update_group(g)
                n += 1
        self.toast("Updating %d subscription(s)..." % n if n else "No subscriptions to update.")

    SUB_EVERY = 60          # seconds between silent refreshes of usage / expiry
    SUB_EVERY_HIDDEN = 300

    def sub_tick(self):
        """Keep usage / expiry rows fresh: re-download every subscription in the background."""
        try:
            hidden = self.root.state() == "withdrawn"
            every = self.SUB_EVERY_HIDDEN if hidden else self.SUB_EVERY
            for g in list(self.cfg["groups"]):
                url = g.get("url")
                if url and url not in self._fetching and time.time() - g.get("checked", 0) >= every:
                    g["checked"] = time.time()
                    self._fetching.add(url)
                    threading.Thread(target=self.refresh_sub, args=(url,), daemon=True).start()
        except tk.TclError:
            return
        self.root.after(10000, self.sub_tick)

    def refresh_sub(self, url):
        try:
            data = fetch_subscription(url)
        except Exception:
            data = None
        self.post(self.apply_refresh, url, data)

    def apply_refresh(self, url, data):
        self._fetching.discard(url)
        g = next((x for x in self.cfg["groups"] if x.get("url") == url), None)
        if not g or not data or not data["links"]:
            return
        changed = (g["links"] != data["links"] or g.get("used") != data["used"]
                   or g.get("total") != data["total"] or g.get("expire") != data["expire"])
        g["links"] = data["links"]
        g.update(used=data["used"], total=data["total"], expire=data["expire"], updated=time.time())
        if changed:
            self.save()
            if self.page == "main":
                self.render_list()

    def copy_json(self):
        if not self.sel:
            self.toast("Select a server first.")
            return
        info = self.get_info(self.sel[1])
        if not info:
            return
        s, h = self.ports()
        cfg = build_run_config(info["outbound"], s, h, self.cfg["bypass_ir"])
        self.copy(json.dumps(cfg, indent=2, ensure_ascii=False))
        self.toast("JSON config copied (it contains the server credentials).")

    # ---------------- ping ----------------
    def ping_selected(self):
        if self.sel:
            self.ping_links([self.sel[1]])
        else:
            self.toast("Select a server first.")

    def ping_all(self):
        links = [l for g in self.cfg["groups"] for l in g["links"]]
        if links:
            self.ping_links(links)

    def ping_links(self, links, gid=None):
        key = gid or "_all"
        valid = [l for l in dict.fromkeys(links) if self.is_real(l)]
        if not valid:
            self.toast("No servers to test.")
            return
        if key in self.test_prog:
            return
        self.test_prog[key] = [0, len(valid)]
        self.toast("Testing %d server(s)..." % len(valid))
        threading.Thread(target=self._ping_worker, args=(valid, key, gid), daemon=True).start()
        if not self._test_ui:
            self._test_ui = True
            self.root.after(400, self.test_ui_tick)

    def _ping_worker(self, valid, key, gid):
        prog = self.test_prog[key]
        obs = [self.get_info(l)["outbound"] for l in valid]

        def cb(i, ms):
            self.pings[valid[i]] = -1 if ms is None else ms
            prog[0] += 1

        try:
            ping_many(obs, cb)
        except CoreError as e:
            self.toast(str(e))
        self.post(self._test_done, valid, key, gid)

    def _test_done(self, valid, key, gid):
        self.test_prog.pop(key, None)
        g = self.find_group(gid) if gid else None
        if g and g.get("free"):
            self.sort_group(g)
        self.save()
        alive = sum(1 for l in valid if self.pings.get(l, -1) >= 0)
        self.toast("Test finished: %d of %d responded." % (alive, len(valid)))
        self.render_list()

    def test_ui_tick(self):
        if not self.test_prog:
            self._test_ui = False
            return
        if self.page == "main":
            self.render_list()
        self.root.after(500, self.test_ui_tick)

    def test_group(self, g):
        self.ping_links(g["links"], g["id"])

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

    def toggle_check(self, k):
        (self.checked.discard if k in self.checked else self.checked.add)(k)
        self.render_list()

    def toggle_dead(self, g):
        dead = {(g["id"], l) for l in g["links"]
                if self.is_real(l) and self.pings.get(l) is not None and self.pings[l] < 0}
        if not dead:
            self.toast("No dead configs yet. Press Test first.")
            return
        if dead <= self.checked:
            self.checked -= dead
        else:
            self.checked |= dead
        self.render_list()

    def delete_checked(self, g):
        keys = {k for k in self.checked if k[0] == g["id"]}
        if self.state == "on" and self.conn in keys:
            keys.discard(self.conn)
        if not keys:
            return
        if not messagebox.askyesno("ZGate", "Delete %d selected config(s) from '%s'?" % (len(keys), g["name"])):
            return
        gone = {k[1] for k in keys}
        g["links"] = [l for l in g["links"] if l not in gone]
        self.checked -= {k for k in self.checked if k[0] == g["id"]}
        for l in gone:
            self.pings.pop(l, None)
        if self.sel and self.sel[0] == g["id"] and self.sel[1] in gone:
            self.sel = None
        self.save()
        self.render_list()
        self.draw_hero()
        self.toast("Deleted %d config(s)." % len(gone))

    # ---------------- free configs ----------------
    FA = ["یک", "دو", "سه", "چهار", "پنج", "شش", "هفت", "هشت", "نه", "ده", "یازده", "دوازده", "سیزده",
          "چهارده", "پانزده", "شانزده", "هفده", "هجده", "نوزده", "بیست"]

    def next_free_name(self):
        names = {g["name"] for g in self.cfg["groups"]}
        i = 1
        while True:
            name = "رایگان " + (self.FA[i - 1] if i <= len(self.FA) else str(i))
            if name not in names:
                return name
            i += 1

    def imp_free(self):
        txt = self.ask_text("Free configs", "Paste a big list of free configs (hundreds are fine), one per line,\n"
                            "or a link to such a list. Each paste becomes its own group and is tested right away.",
                            multiline=True)
        if txt:
            self.import_free(txt)

    def import_free(self, text):
        links, skipped = extract_links(text)
        if links:
            self.make_free_group(links, skipped)
            return
        urls = [t for t in text.split() if is_url(t)]
        if not urls:
            self.toast("No supported links found.")
            return
        self.toast("Fetching list...")
        for u in urls:
            threading.Thread(target=self.fetch_free, args=(u,), daemon=True).start()

    def fetch_free(self, url):
        try:
            data = fetch_subscription(url)
        except Exception as e:
            self.toast("Could not fetch the list: %s" % e)
            return
        self.post(self.make_free_group, data["links"], data["skipped"])

    def make_free_group(self, links, skipped=0):
        uniq = []
        seen = set()
        for l in links:
            if l not in seen and self.get_info(l):
                seen.add(l)
                uniq.append(l)
        if not uniq:
            self.toast("No valid configs found.")
            return
        g = {"id": uuid.uuid4().hex[:8], "name": self.next_free_name(), "url": "", "free": True,
             "links": uniq, "updated": time.time()}
        self.cfg["groups"].append(g)
        self.open_groups.add(g["id"])
        self.save()
        self.render_list()
        self.toast("%s: %d configs. Testing..." % (g["name"], len(uniq)))
        self.test_group(g)

    # ---------------- connect / disconnect ----------------
    def on_power(self):
        if self.state == "busy":
            return
        if self.state == "on":
            self.disconnect()
        else:
            self.connect_selected()

    def connect_selected(self):
        if not self.sel:
            self.toast("Select a server first.")
            return
        if self.state == "busy":
            return
        if not self.is_real(self.sel[1]):
            self.toast("This entry is not a server.")
            return
        if self.state == "on" and self.hot and self.conn and self.sel != self.conn:
            threading.Thread(target=self.hot_switch, args=(self.sel[0], self.sel[1], "manual"), daemon=True).start()
            return
        self.set_state("busy")
        threading.Thread(target=self._connect_thread, args=self.sel, daemon=True).start()

    def connect_core(self, gid, link):
        info = self.get_info(link)
        if not info:
            raise CoreError("Invalid server link.")
        s, h = self.ports()
        api = free_ports(1)[0]
        cfg = build_run_config(info["outbound"], s, h, self.cfg["bypass_ir"], api_port=api)
        with self.lock:
            self.core.start(cfg, h)
            self.api_port = api
            self.hot = api_override(api, "srv-0")      # hot-swap mode if the core's API answers
            self.pool, self.tag_n, self.retired, self.active_tag = {"srv-0": link}, 1, [], "srv-0"
            if self.cfg["mode"] == "system":
                set_system_proxy(True, "127.0.0.1:%d" % h)
                self.proxy_set = True
        self.conn = (gid, link)
        return info

    def _connect_thread(self, gid, link):
        try:
            info = self.connect_core(gid, link)
        except Exception as e:
            self.post(self.set_state, "off")
            self.event("Connect failed: %s" % e, "warn")
            self.toast("Connect failed: %s" % e)
            return
        self.event("Connected to %s" % info["name"], "ok")
        self.post(self.on_connected)

    def on_connected(self):
        self.t0 = time.time()
        self.cur_ping = None
        self.set_state("on")
        self.render_list()
        if self.mon_stop:
            self.mon_stop.set()
        self.mon_stop = threading.Event()
        threading.Thread(target=self.pilot_loop if self.hot else self.monitor_loop,
                         args=(self.mon_stop,), daemon=True).start()
        s, h = self.ports()
        if self.cfg["mode"] != "system":
            self.toast("Proxy only: SOCKS 127.0.0.1:%d  |  HTTP 127.0.0.1:%d" % (s, h))

    def disconnect(self):
        if self.mon_stop:
            self.mon_stop.set()
        self.cleanup()
        self.conn = None
        self.cur_ping = None
        self.set_state("off")
        self.render_list()
        self.event("Disconnected", "info")

    def cleanup(self):
        try:
            self.core.stop()
        finally:
            if self.proxy_set:
                try:
                    set_system_proxy(False)
                except Exception:
                    pass
                self.proxy_set = False

    def set_state(self, s):
        self.state = s
        self.draw_hero()

    # ---------------- watchdog ----------------
    # ---------------- smart pilot ----------------
    def record(self, link, ms):
        h = self.hist.setdefault(link, collections.deque(maxlen=8))
        h.append(ms)
        self.pings[link] = -1 if ms is None else ms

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
        return sc

    def hot_switch(self, gid, link, reason):
        """Move new connections to another server instantly, without restarting the core."""
        info = self.get_info(link)
        if not info or not self.hot or self.state != "on":
            return False
        self.switching = True
        try:
            with self.lock:
                tag = next((t for t, l in self.pool.items() if l == link), None)
                if tag is None:
                    tag = "srv-%d" % self.tag_n
                    self.tag_n += 1
                    if not api_add_outbound(self.api_port, tag, info["outbound"]):
                        self.event("Could not add %s to the core" % info["name"], "warn")
                        return False
                    self.pool[tag] = link
                prev_tag, prev = self.active_tag, self.conn
                if not api_override(self.api_port, tag):
                    self.event("Switch failed", "warn")
                    return False
                self.active_tag = tag
                self.conn = (gid, link)
            ms = http_ping(self.ports()[1], 6)
            if ms is None and reason != "manual":
                with self.lock:                                   # roll back, the old path is still there
                    if api_override(self.api_port, prev_tag):
                        self.active_tag, self.conn = prev_tag, prev
                self.record(link, None)
                self.event("%s did not pass the check, staying put" % info["name"], "warn")
                return False
            self.retired.append((prev_tag, time.time()))
            self.sel = (gid, link)
            self.cfg["selected"] = {"gid": gid, "link": link}
            self.save()
            self.cur_ping = ms
            self.t0 = time.time()
            self.last_switch = time.time()
            if ms is not None:
                self.record(link, ms)
            self.event("%s: %s (%s)" % (reason.capitalize() if reason == "manual" else reason, info["name"],
                                        "%d ms" % ms if ms is not None else "no reply"), "ok")
            self.post(self.render_list)
            self.post(self.draw_hero)
            return True
        finally:
            self.switching = False

    def reap_outbounds(self):
        """Drop retired outbounds a minute after the last switch so old connections can finish."""
        keep = []
        for tag, t in self.retired:
            if tag != self.active_tag and time.time() - t > 90:
                api_remove_outbound(self.api_port, tag)
                self.pool.pop(tag, None)
            elif tag != self.active_tag:
                keep.append((tag, t))
        self.retired = keep

    def scan_set(self, g):
        links = [l for l in g["links"] if self.is_real(l)]
        if len(links) <= 40:
            return links
        cur = self.conn[1]
        ranked = sorted((l for l in links if l != cur and self.score(l) is not None), key=self.score)
        pick = [cur] + ranked[:14]
        rest = [l for l in links if l not in set(pick)]
        n = 25
        start = self.rot % max(1, len(rest))
        pick += (rest[start:] + rest[:start])[:n]
        self.rot += n
        return pick

    def pilot_loop(self, stop):
        wait = 2
        while True:
            self.next_check = time.time() + wait
            if stop.wait(wait):
                return
            t0 = time.time()
            try:
                self.pilot_cycle(stop)
            except Exception as e:
                self.log("pilot: %s" % e)
            self.checking = False
            wait = max(2, int(self.cfg["interval"]) - (time.time() - t0))

    def pilot_cycle(self, stop):
        if self.state != "on" or not self.conn:
            return
        gid, cur = self.conn
        g = self.find_group(gid)
        self.reap_outbounds()
        # 1) is the real path alive right now?
        self.checking, self.scan_note = True, "Checking connection..."
        lv = {}
        lt = threading.Thread(target=lambda: lv.update(ms=http_ping(self.ports()[1], 3)), daemon=True)
        lt.start()
        # 2) probe the group (the active server included) in parallel
        cands = self.scan_set(g) if g else [cur]
        if cur not in cands:
            cands.append(cur)
        self.scan_note = "Scanning %d servers..." % len(cands)
        res = {}

        def cb(i, ms):
            res[cands[i]] = ms
            self.record(cands[i], ms)

        try:
            ping_many([self.get_info(l)["outbound"] for l in cands], cb, timeout=4, chunk=50, cores=3,
                      workers=50, cancel=stop)
        except CoreError as e:
            self.event(str(e), "warn")
            return
        lt.join(4)
        live = lv.get("ms")
        if live is not None:
            self.cur_ping = live
        self.checking = False
        if stop.is_set() or self.state != "on" or not self.conn or self.conn[1] != cur:
            return
        self.post(self.render_list)
        if not self.cfg["auto_switch"]:
            return
        # 3) decide
        alive = [(self.score(l), l) for l in cands if l != cur and res.get(l) is not None]
        alive.sort()
        cur_dead = live is None and res.get(cur) is None
        if cur_dead:
            self.cur_ping = None
            if alive:
                self.hot_switch(gid, alive[0][1], "Server down, moved to")
            else:
                self.event("No working server found in this group", "warn")
            self.better = (None, 0)
            return
        if not alive:
            self.better = (None, 0)
            return
        cs, (bs, best) = self.score(cur), alive[0]
        gain = 1.0 - float(self.cfg.get("gain_pct", 25)) / 100.0
        if cs is not None and bs < cs * gain and cs - bs >= 40 and time.time() - self.last_switch > 20:
            _, n = self.better
            n = n + 1 if self.better[0] == best else 1
            self.better = (best, n)
            if n >= 2:                                   # confirmed on two scans in a row
                self.better = (None, 0)
                self.hot_switch(gid, best, "Faster server")
        else:
            self.better = (None, 0)

    def monitor_loop(self, stop):
        fails = 0
        wait = 2
        while True:
            self.next_check = time.time() + wait
            if stop.wait(wait):
                return
            wait = int(self.cfg["interval"])
            if self.state != "on":
                continue
            self.checking = True
            ms = http_ping(self.ports()[1])
            self.checking = False
            if ms is not None:
                fails = 0
                self.cur_ping = ms
                if self.conn:
                    self.pings[self.conn[1]] = ms
                continue
            fails += 1
            self.cur_ping = None
            info = self.get_info(self.conn[1]) if self.conn else None
            self.event("%s timed out (%d of %d)" % (info["name"] if info else "Server", fails,
                                                    int(self.cfg["fail_limit"])), "warn")
            if fails >= int(self.cfg["fail_limit"]) and self.cfg["auto_switch"]:
                fails = 0
                self.auto_switch(stop)

    def auto_switch(self, stop):
        if not self.conn:
            return
        g = self.find_group(self.conn[0])
        cur = self.conn[1]
        cands = [l for l in (g["links"] if g else []) if l != cur and self.is_real(l)][:60]
        if not cands:
            self.event("No other server to switch to", "warn")
            return
        self.switching = True
        try:
            t = time.time()
            try:
                res = ping_servers([self.get_info(l)["outbound"] for l in cands])
            except CoreError as e:
                self.event(str(e), "warn")
                return
            self.event("Tested %d servers in %.1f s" % (len(cands), time.time() - t), "info")
            for l, ms in zip(cands, res):
                self.pings[l] = -1 if ms is None else ms
            alive = sorted((ms, l) for l, ms in zip(cands, res) if ms is not None)
            if stop.is_set():
                return
            if not alive:
                self.event("No working server found", "warn")
                return
            ms, best = alive[0]
            try:
                self.connect_core(g["id"], best)
            except Exception as e:
                self.event("Switch failed: %s" % e, "warn")
                return
            self.sel = (g["id"], best)
            self.cur_ping = ms
            self.t0 = time.time()
            self.event("Switched to %s (%d ms)" % (self.get_info(best)["name"], ms), "ok")
            self.post(self.render_list)
        finally:
            self.switching = False

    # ---------------- timers ----------------
    def tick(self):
        now = time.time()
        c = psutil.net_io_counters()
        dt = max(now - self.last_t, 0.001)
        self.down_rate = (c.bytes_recv - self.last.bytes_recv) / dt / 1024.0
        self.up_rate = (c.bytes_sent - self.last.bytes_sent) / dt / 1024.0
        self.down_hist.append(self.down_rate)
        self.up_hist.append(self.up_rate)
        self.last, self.last_t = c, now
        if not self._fading and self.root.state() == "normal":
            try:
                if float(self.root.attributes("-alpha")) < 0.99:
                    self._alpha(1.0)                 # never leave the window see-through
            except (tk.TclError, ValueError):
                pass
        self.draw_hero()
        self.root.after(500, self.tick)

    # ---------------- system tray ----------------
    def start_tray(self):
        self.tray = None
        self.tray_q = queue.Queue()
        if not IS_WIN:
            return
        try:
            import pystray
            from PIL import Image
            base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
            img = Image.open(os.path.join(base, "zvpn.ico"))
            if (64, 64) in img.info.get("sizes", ()):
                img.size = (64, 64)
            img.load()
            img = img.convert("RGBA")
            q = self.tray_q
            menu = pystray.Menu(
                pystray.MenuItem("Open ZGate", lambda *a: q.put("show"), default=True),
                pystray.MenuItem(lambda item: "Disconnect" if self.state != "off" else "Connect",
                                 lambda *a: q.put("toggle")),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Exit", lambda *a: q.put("quit")))
            self.tray = pystray.Icon("ZGate", img, "ZGate", menu)
            self.tray.run_detached()
        except Exception:
            self.tray = None
            return
        self._tray_title = ""
        self.root.after(200, self.tray_poll)

    def tray_poll(self):
        try:
            while True:
                cmd = self.tray_q.get_nowait()
                if cmd == "show":
                    self.show_window()
                elif cmd == "toggle":
                    if self.state == "off":
                        self.connect_selected()
                    else:
                        self.disconnect()
                elif cmd == "quit":
                    self.quit_app()
                    return
        except queue.Empty:
            pass
        title = "ZGate"
        if self.state == "on" and self.conn:
            info = self.get_info(self.conn[1]) or {}
            title = "ZGate - Connected: %s" % (info.get("name") or "")
        elif self.state == "busy":
            title = "ZGate - Connecting..."
        if title != self._tray_title and self.tray:
            self._tray_title = title
            try:
                self.tray.title = title[:120]
            except Exception:
                pass
        self.root.after(300, self.tray_poll)

    def show_window(self):
        self.root.deiconify()
        if not self.native:
            self.root.after(40, self._reframe)
        else:
            self.root.lift()
        try:
            self.root.focus_force()
        except tk.TclError:
            pass

    def on_close(self):
        if self.cfg.get("close_to_tray", True) and getattr(self, "tray", None):
            self.fade(1.0, 0.0, 110, lambda: (self.root.withdraw(), setattr(self, "_was_hidden", True)))
            return
        self.quit_app()

    def quit_app(self):
        if getattr(self, "tray", None):
            try:
                self.tray.stop()
            except Exception:
                pass
        if self.mon_stop:
            self.mon_stop.set()
        self.cleanup()
        self.read_entries(silent=True)
        self.save()
        self.root.destroy()


def main():
    enable_dpi_awareness()
    root = tk.Tk()
    app = App(root)
    if not find_xray():
        app.toast("Xray core not found. Reinstall ZGate, or put xray.exe next to zvpn.py.")
    root.mainloop()


if __name__ == "__main__":
    main()
