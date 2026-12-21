"""Every page that scrolls can be scrolled down until its last widget is fully visible (any size, any font size)."""
import os, sys, tempfile, time
os.environ["QT_QPA_PLATFORM"] = "offscreen"; os.environ["ZGATE_NO_SINGLE"] = "1"
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from PySide6.QtWidgets import QApplication, QScrollArea, QWidget
from PySide6.QtGui import QIcon, QFont
import zgate
from backend import Backend

app = QApplication([])
def pump(n=6):
    for _ in range(n):
        app.processEvents(); time.sleep(0.03)
bad = []
for lang in ("fa", "en"):
    for scale in (1.0, 1.5):
        f = app.font(); base = f.pointSizeF() if f.pointSizeF() > 0 else 9.0
        for size in ((900, 600), (1040, 720), (1500, 560), (1300, 640), (760, 560)):
            b = Backend(); b.cfg.update(onboarded=True, lang=lang)
            f2 = QFont(app.font()); f2.setPointSizeF(base * scale); app.setFont(f2)
            w = zgate.MainWindow(b, QIcon()); w.resize(*size); w.show(); pump()
            for i in range(w.stack.count()):
                sc = w.stack.widget(i)
                if not isinstance(sc, QScrollArea):
                    continue
                w.goto(i); pump()
                sc.verticalScrollBar().setValue(sc.verticalScrollBar().maximum()); pump()
                page = sc.widget()
                # lowest visible child of the page, measured in viewport coordinates
                low = 0
                for ch in page.findChildren(QWidget):
                    if ch.isVisibleTo(page) and ch.height() > 0 and ch.width() > 0:
                        low = max(low, ch.mapTo(sc.viewport(), ch.rect().bottomLeft()).y())
                if low > sc.viewport().height() + 1:
                    bad.append((lang, scale, size, i, low, sc.viewport().height()))
            w.close(); w.deleteLater(); pump(2)
            app.setFont(f)
if bad:
    for x in bad[:12]: print("CUT OFF", x)
    raise SystemExit("%d pages cannot be scrolled to the end" % len(bad))

# the page height follows what the content needs at the real width (this is what keeps the end reachable)
b = Backend(); b.cfg.update(onboarded=True, lang="fa")
w = zgate.MainWindow(b, QIcon()); w.resize(820, 520); w.show(); pump()
for i in range(w.stack.count()):
    sc = w.stack.widget(i)
    if isinstance(sc, zgate.FitScroll):
        w.goto(i); pump()
        lay = sc.widget().layout()
        need = lay.totalHeightForWidth(max(200, sc.viewport().width() - 2)) if lay.hasHeightForWidth() else 0
        assert sc.widget().minimumHeight() >= max(need, lay.totalMinimumSize().height()) + zgate.FitScroll.PAD - 2, (i, sc.widget().minimumHeight(), need)
        sc.verticalScrollBar().setValue(sc.verticalScrollBar().maximum()); pump()
        assert sc.verticalScrollBar().maximum() > 0
# both long pages use it
assert sum(isinstance(w.stack.widget(i), zgate.FitScroll) for i in range(w.stack.count())) == 2
print("scroll ok")
