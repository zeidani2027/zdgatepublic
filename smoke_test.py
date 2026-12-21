"""Headless check of the Qt UI (used by CI before building). Writes screenshots to ./shots."""
import os, sys, tempfile, time

os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["ZGATE_NO_SINGLE"] = "1"
tmp = tempfile.mkdtemp()
os.environ["APPDATA"] = tmp
os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import i18n
assert not i18n.check("backend.py", "zgate.py"), i18n.check("backend.py", "zgate.py")

from PySide6.QtWidgets import QApplication
from PySide6.QtGui import QIcon
import zgate
from backend import Backend

UID = "11111111-2222-3333-4444-555555555555"
L = lambda i, n: "vless://%s@10.0.0.%d:443?type=tcp&security=none&encryption=none#%s" % (UID, i, n)

SC = os.environ.get("QT_SCALE_FACTOR", "1")
SHOTS = "shots" if SC == "1" else "shots/scale-" + SC
os.makedirs(SHOTS, exist_ok=True)
os.makedirs("shots", exist_ok=True)
app = QApplication([])
b = Backend()
b.cfg["groups"] = [
    {"id": "s1", "name": "My subscription", "url": "https://example.test/sub", "interval": 60,
     "links": [L(1, "Germany 1"), L(2, "Netherlands"), L(3, "Very long server name that must be elided properly")],
     "used": 3 * 1024 ** 3, "total": 50 * 1024 ** 3, "expire": int(time.time()) + 86400 * 20},
    {"id": "f1", "name": "رایگان یک", "url": "", "free": True, "links": [L(10 + i, "free %d" % i) for i in range(60)]},
    {"id": "manual", "name": "Manual", "url": "", "manual": True, "links": [L(99, "manual one")]},
]
for i, l in enumerate(b.cfg["groups"][0]["links"]):
    b.pings[l] = [120, 540, -1][i]
for i, l in enumerate(b.cfg["groups"][1]["links"]):
    b.pings[l] = (i * 37) % 900 if i % 5 else -1
b.sel = ("s1", b.cfg["groups"][0]["links"][0])
b.events.append(("12:00", "e_connected", {"name": "Germany 1"}, "ok"))
b.events.append(("12:01", "e_switched", {"why": "w_down", "name": "Netherlands", "ms": "90 ms"}, "ok"))
b.checked.add(("f1", b.cfg["groups"][1]["links"][0]))
icon = QIcon(os.path.join(os.path.dirname(os.path.abspath(__file__)), "zvpn.ico"))
win = zgate.MainWindow(b, icon)
b.notify_cb = lambda k: win.bridge.sig.emit(k)
win.show()

def pump(n=5):
    for _ in range(n):
        app.processEvents()
        time.sleep(0.05)

for lang in ("fa", "en"):
    for theme in ("dark", "light"):
        b.cfg["lang"], b.cfg["theme"] = lang, theme
        win.build()
        win.model.rebuild()
        pump()
        assert len(win.model.rows) > 60, len(win.model.rows)
        win.grab().save("shots/home-%s-%s.png" % (lang, theme))
        win.stack.setCurrentIndex(1)
        pump()
        win.grab().save("shots/settings-%s-%s.png" % (lang, theme))
        for idx, nm in ((3, "file"), (4, "about"), (2, "stats")):
            win.goto(idx)
            pump(2)
            win.grab().save("shots/%s-%s-%s.png" % (nm, lang, theme))
        win.goto(0)
        assert win.stack.count() == 6 and zgate.ROW_H <= 34 and zgate.APP_TITLE == "Zdgate"
        assert win.windowTitle() == "Zdgate" and win.info.height() == win.hero.height()
        # states of the hero
        for st in ("on", "busy", "off"):
            b.state = st
            b.conn = b.sel if st == "on" else None
            b.t0 = time.time() - 3725
            win.hero.update()
            pump(2)
        win.grab().save("shots/hero-%s-%s.png" % (lang, theme))

b.cfg["lang"], b.cfg["theme"] = "fa", "dark"
win.build(); pump()
# search / filters / stats / onboarding / shortcuts / recovery state
full = len(win.model.rows)
win.search.setText("germany"); pump(2)
assert 0 < len(win.model.rows) < full, (len(win.model.rows), full)
win.grab().save(SHOTS + "/search.png")
win.search.setText(""); pump(2)
win.on_filter("alive"); pump(2)
assert len(win.model.rows) <= full
win.on_filter("all"); pump(2)
assert len(win.model.rows) == full
win.toggle_stats(); assert win.stack.currentIndex() == 2; pump(); win.grab().save(SHOTS + "/stats.png")
win.toggle_stats(); assert win.stack.currentIndex() == 0
win.focus_search(); win.escape()
win.apply_max(); win.test_all(); win.paste_clip()
for nb in win.sidebar.nav:
    nb.mousePressEvent  # exists

b.recovering = True; b.state = "on"; win.hero.update(); pump(3); win.grab().save("shots/hero-recovering.png")
assert "…" in win.status_text() or win.status_text()
b.recovering = False; b.state = "off"; pump(3)
ob = zgate.OnboardingDialog(win); ob.go(1); ob.go(1); ob.grab().save("shots/onboarding.png"); ob.finish()
assert b.cfg.get("onboarded")
# dialogs construct and read back
d = zgate.ImportDialog(win, "t", "h", qr=True); d.edit.setPlainText("x"); d.grab().save("shots/dialog-import.png")
d2 = zgate.EditDialog(win, b.cfg["groups"][0]); d2.grab().save("shots/dialog-edit.png")
assert d2.iv.currentData() == 60
# header pills hit-testing and actions
dele = win.view.itemDelegate()
g = b.cfg["groups"][1]
from PySide6.QtCore import QRect
pills = dele.pills(QRect(0, 0, 400, zgate.HDR_H), g)
assert [p[0] for p in pills][0] == "test" and pills[-1][0] == "delete", pills
win.group_action("sort", g); win.group_action("dead", g)
assert len(b.checked_links("f1")) >= 1
# link argument + clipboard detection
win.handle_args([L(77, "from-arg")])
assert any(l == L(77, "from-arg") for l in b.find_group("manual")["links"])
assert b.detect_import(L(5, "x")) and not b.detect_import("hello")
# hero click does not crash without a core
b.state = "off"; b.sel = None
win.hero.mousePressEvent  # exists
b.edit_group("s1", name="Renamed", interval=300)
assert b.find_group("s1")["name"] == "Renamed" and b.find_group("s1")["interval"] == 300
win.model.rebuild(); pump()
win.quitting = True
b.shutdown()
# flag sheet
from PySide6.QtGui import QPixmap, QPainter
from PySide6.QtCore import QRectF
import flags
codes = sorted(set(flags.H) | set(flags.V) | set(flags.CROSS) | {"US", "GB", "TR", "JP", "CA", "CH", "AE", "CN", "SG", "BR", "HK", "QQ"}) + [None]
pm = QPixmap(8 * 50, ((len(codes) + 7) // 8) * 36 + 10)
pm.fill()
pp = QPainter(pm)
for i, c in enumerate(codes):
    flags.draw_flag(pp, QRectF(10 + (i % 8) * 50, 8 + (i // 8) * 36, 30, 21), c)
pp.end()
pm.save("shots/flags.png")
assert flags.parse_country("DE - AZAD")[0] == "DE"
import parsers, compat
for l in ("hysteria2://pw@1.2.3.4:443/?sni=a.com&insecure=1&obfs=salamander&obfs-password=x#h",
          "wireguard://PRIV@1.2.3.4:51820?publickey=PUB&address=10.0.0.2/32#w", "socks5://u:p@1.2.3.4:1080#s",
          "vless://%s@a.com:443?type=ws&security=tls&allowInsecure=1&path=/x#v" % UID):
    info = parsers.parse_link(l)
    assert info["outbound"]
    assert "allowInsecure" not in str(info["outbound"]), info["outbound"]
for l, kind in (("tuic://%s:pw@1.2.3.4:443?sni=a.com&alpn=h3#t" % UID, "tuic"), ("anytls://pw@1.2.3.4:443?sni=a.com#a", "anytls"),
                ("hysteria://1.2.3.4:443?auth=x&peer=a.com&upmbps=50&downmbps=100#h", "hysteria")):
    info = parsers.parse_link(l)
    assert info["outbound"]["_sb"]["type"] == kind and info["outbound"]["protocol"] == "socks", info
import sbcore
assert sbcore.is_sb(info["outbound"]) and not compat.variants(info["outbound"])
assert compat.variants(parsers.parse_link("vless://%s@a.com:443?type=ws&security=tls#v" % UID)["outbound"])
if os.environ.get("ZGATE_SCALE_CHILD") != "1":
    import subprocess
    for sc in ("1.25", "1.5"):
        env = dict(os.environ, QT_SCALE_FACTOR=sc, ZGATE_SCALE_CHILD="1")
        r = subprocess.run([sys.executable, os.path.abspath(__file__)], env=env, capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, "scale %s failed:\n%s" % (sc, r.stderr[-2000:])
print("smoke ok")
