"""Zdgate - Qt (PySide6) user interface.

Everything that is not drawing lives in backend.py; this file only shows it.
If Qt is missing or fails to start, main() falls back to the classic Tk window (zvpn.py).
"""
import os
import sys
import time
import traceback

import i18n
from i18n import tr


def _base_dir():
    return getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))


def _log_crash(text):
    try:
        from engine import DATA_DIR
        with open(os.path.join(DATA_DIR, "crash.log"), "a", encoding="utf-8") as f:
            f.write("[%s]\n%s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), text))
    except Exception:
        pass


def _classic():
    import zvpn
    zvpn.main()


try:
    from PySide6.QtCore import (QAbstractListModel, QEasingCurve, QEvent, QModelIndex, QObject, QPointF, QRect,
                                QRectF, QSize, Qt, QTimer, QVariantAnimation, Signal)
    from PySide6.QtGui import (QAction, QBrush, QColor, QConicalGradient, QFont, QFontMetrics, QIcon,
                               QKeySequence, QLinearGradient, QPainter, QPainterPath, QPen, QRadialGradient,
                               QShortcut)
    from PySide6.QtNetwork import QLocalServer, QLocalSocket
    from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFrame,
                                   QGridLayout, QHBoxLayout, QLabel, QLineEdit, QListView, QListWidget,
                                   QListWidgetItem, QMenu, QMessageBox, QPlainTextEdit, QPushButton,
                                   QScrollArea, QSizeGrip, QSpinBox, QStackedWidget, QStyledItemDelegate,
                                   QSystemTrayIcon, QVBoxLayout, QWidget)
    HAVE_QT = True
except ImportError:                                            # pragma: no cover
    HAVE_QT = False

import backend as bk
from backend import Backend, fmt_bytes, SUB_INTERVALS
from parsers import extract_links
from flags import draw_flag, parse_country
from theme import THEMES

_FH = None
SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "wireguard://",
           "socks://", "socks5://")
FONT = "Segoe UI" if sys.platform.startswith("win") else "Sans Serif"
T = dict(THEMES["dark"])


SHADOW = 14
APP_TITLE = "Zdgate"
APP_VERSION = "1.5.0"
BUILD_DATE = "2026-10-29"
DEVELOPER = "zeidani2027"
TWEAK = {"dark": {}, "light": {}}


def qc(name):
    return QColor(T[name])


def interval_label(sec):
    if sec <= 0:
        return tr("manual_update")
    if sec < 3600:
        return tr("min", n=sec // 60)
    if sec < 86400:
        return tr("hour", n=sec // 3600)
    return tr("day", n=sec // 86400)


def make_qss():
    return """
    QWidget {{ color:{text}; font-family:'{font}'; font-size:10pt; }}
    #root {{ background:transparent; border:none; }}
    QDialog, QMenu {{ background:{panel}; }}
    QMenu {{ border:1px solid {border}; padding:4px; }}
    QMenu::item {{ padding:6px 18px; border-radius:6px; }}
    QMenu::item:selected {{ background:{accent_bg}; color:{accent_text}; }}
    QLabel {{ background:transparent; }}
    QPlainTextEdit, QLineEdit, QSpinBox, QComboBox {{ background:{panel2}; border:1px solid {border};
        border-radius:8px; padding:6px 8px; selection-background-color:{accent}; selection-color:{btn_text}; }}
    QComboBox QAbstractItemView {{ background:{panel}; selection-background-color:{accent_bg}; }}
    QPushButton {{ background:{panel2}; border:1px solid {border}; border-radius:8px; padding:6px 16px; }}
    QPushButton:hover {{ background:{hover}; }}
    QPushButton#primary {{ background:{accent}; color:{btn_text}; border:none; font-weight:600; }}
    QCheckBox {{ spacing:8px; }}
    QCheckBox::indicator {{ width:18px; height:18px; border-radius:5px; border:1px solid {faint};
        background:{panel2}; }}
    QCheckBox::indicator:checked {{ background:{accent}; border-color:{accent}; }}
    QScrollArea {{ border:none; background:transparent; }}
    QScrollBar:vertical {{ background:transparent; width:8px; margin:0; }}
    QScrollBar::handle:vertical {{ background:{border}; border-radius:4px; min-height:30px; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ height:0; }}
    #card {{ background:{panel}; border:1px solid {border}; border-radius:12px; }}
    #banner {{ background:{accent_bg}; border:1px solid {accent}; border-radius:12px; }}
    #toast {{ color:{muted}; }}
    QListWidget {{ background:transparent; border:none; }}
    """.format(font=FONT, **T)


def fmt_top(top):
    """'timeout:5,reset:3' -> localized 'timeout 5, dropped 3'."""
    out = []
    for part in top.split(","):
        name, _, n = part.partition(":")
        k = "wl_" + name
        out.append("%s %s" % (tr(k), n))
    return ("، " if i18n.is_rtl() else ", ").join(out)


def is_plain_ob(ob):
    """Plain VLESS: no TLS / Reality and no VLESS encryption (self-contained, does not depend on parsers.py)."""
    try:
        if ob.get("protocol") != "vless" or (ob.get("streamSettings") or {}).get("security", "none") != "none":
            return False
        return (ob["settings"]["vnext"][0]["users"][0].get("encryption") or "none") == "none"
    except (KeyError, IndexError, TypeError, AttributeError):
        return False


def tr_short(why):
    """Short word for the ping pill of a dead server ("×" when the reason is unknown)."""
    key = "ws_%s" % why
    return tr(key) if why and i18n.has(key) else "×"


def pill_font(size=9, bold=False):
    f = QFont(FONT)
    f.setPointSizeF(size)
    f.setBold(bold)
    return f


# ====================================================================== small custom widgets
RADIUS = 12


def lead_al():
    return Qt.AlignmentFlag.AlignRight if i18n.is_rtl() else Qt.AlignmentFlag.AlignLeft


def round_path(r, tl=0.0, tr_=0.0, br=0.0, bl=0.0):
    """Rectangle path with an individual radius per corner."""
    x, y, w, h = r.x(), r.y(), r.width(), r.height()
    path = QPainterPath()
    path.moveTo(x + tl, y)
    path.lineTo(x + w - tr_, y)
    if tr_:
        path.arcTo(QRectF(x + w - 2 * tr_, y, 2 * tr_, 2 * tr_), 90, -90)
    path.lineTo(x + w, y + h - br)
    if br:
        path.arcTo(QRectF(x + w - 2 * br, y + h - 2 * br, 2 * br, 2 * br), 0, -90)
    path.lineTo(x + bl, y + h)
    if bl:
        path.arcTo(QRectF(x, y + h - 2 * bl, 2 * bl, 2 * bl), 270, -90)
    path.lineTo(x, y + tl)
    if tl:
        path.arcTo(QRectF(x, y, 2 * tl, 2 * tl), 180, -90)
    path.closeSubpath()
    return path


def _ln(p, *pts):
    for a, b in zip(pts, pts[1:]):
        p.drawLine(QPointF(a[0], a[1]), QPointF(b[0], b[1]))


def draw_glyph(p, kind, c, col, w=1.6, s=1.0):
    """Small line icons drawn in a +-8 unit box around c (no image files needed)."""
    import math
    p.save()
    pen = QPen(col, w / s)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.translate(c)
    p.scale(s, s)
    if kind == "min":
        _ln(p, (-5, 3), (5, 3))
    elif kind == "max":
        p.drawRoundedRect(QRectF(-5, -5, 10, 10), 1.5, 1.5)
    elif kind == "restore":
        p.drawRoundedRect(QRectF(-5, -2, 7, 7), 1.2, 1.2)
        _ln(p, (-2, -2), (-2, -5), (5, -5), (5, 2), (2, 2))
    elif kind == "close":
        _ln(p, (-5, -5), (5, 5))
        _ln(p, (5, -5), (-5, 5))
    elif kind == "home":
        _ln(p, (-7.5, 0), (0, -7), (7.5, 0))
        _ln(p, (-5.5, -1.5), (-5.5, 6.5), (5.5, 6.5), (5.5, -1.5))
        _ln(p, (-1.8, 6.5), (-1.8, 2.5), (1.8, 2.5), (1.8, 6.5))
    elif kind == "folder":
        _ln(p, (-7, -4.5), (-7, 6), (7, 6), (7, -2), (0.5, -2), (-1.5, -4.5), (-7, -4.5))
    elif kind == "gear":
        for i in range(8):
            p.save()
            p.rotate(i * 45)
            _ln(p, (0, -7.2), (0, -5))
            p.restore()
        p.drawEllipse(QPointF(0, 0), 4.6, 4.6)
        p.drawEllipse(QPointF(0, 0), 1.7, 1.7)
    elif kind == "stats":
        for i, hgt in enumerate((5, 9, 13)):
            _ln(p, (-6 + i * 6, 7), (-6 + i * 6, 7 - hgt))
    elif kind == "info":
        p.drawEllipse(QPointF(0, 0), 7, 7)
        _ln(p, (0, -0.5), (0, 3.8))
        p.drawPoint(QPointF(0, -3.4))
    elif kind == "globe":
        p.drawEllipse(QPointF(0, 0), 7, 7)
        p.drawEllipse(QPointF(0, 0), 3, 7)
        _ln(p, (-7, 0), (7, 0))
    elif kind == "server":
        p.drawRoundedRect(QRectF(-6.5, -7, 13, 5.2), 1.6, 1.6)
        p.drawRoundedRect(QRectF(-6.5, 1.8, 13, 5.2), 1.6, 1.6)
        p.drawPoint(QPointF(-3.6, -4.4))
        p.drawPoint(QPointF(-3.6, 4.4))
    elif kind == "clock":
        p.drawEllipse(QPointF(0, 0), 7, 7)
        _ln(p, (0, -3.8), (0, 0), (3, 2))
    elif kind == "signal":
        for i, hgt in enumerate((3, 6, 9, 12)):
            _ln(p, (-6 + i * 4, 6), (-6 + i * 4, 6 - hgt))
    elif kind == "updown":
        _ln(p, (-3, 6.5), (-3, -6.5))
        _ln(p, (-6, -3.5), (-3, -6.5), (0, -3.5))
        _ln(p, (3, -6.5), (3, 6.5))
        _ln(p, (0, 3.5), (3, 6.5), (6, 3.5))
    elif kind == "shield":
        path = QPainterPath()
        path.moveTo(0, -8.5)
        path.lineTo(7, -5.6)
        path.lineTo(7, 0.5)
        path.cubicTo(7, 4.6, 3.4, 7.4, 0, 9)
        path.cubicTo(-3.4, 7.4, -7, 4.6, -7, 0.5)
        path.lineTo(-7, -5.6)
        path.closeSubpath()
        p.drawPath(path)
        _ln(p, (-3, 0.2), (-0.8, 2.8), (3.4, -2.6))
    elif kind == "refresh":
        p.drawArc(QRectF(-6, -6, 12, 12), 60 * 16, 280 * 16)
        _ln(p, (3.6, -7.4), (3.2, -3.6), (6.8, -4.2))
    elif kind == "plus":
        _ln(p, (-6, 0), (6, 0))
        _ln(p, (0, -6), (0, 6))
    elif kind == "bolt":
        _ln(p, (1.5, -7.5), (-4.5, 1), (0, 1), (-1.5, 7.5), (4.5, -1.5), (0, -1.5), (1.5, -7.5))
    elif kind == "star":
        pts = []
        for i in range(10):
            ang = math.radians(-90 + i * 36)
            rad = 7.5 if i % 2 == 0 else 3.2
            pts.append((rad * math.cos(ang), rad * math.sin(ang)))
        _ln(p, *(pts + [pts[0]]))
    elif kind == "chev_r":
        _ln(p, (-2.5, -5), (2.5, 0), (-2.5, 5))
    elif kind == "chev_d":
        _ln(p, (-5, -2.5), (0, 2.5), (5, -2.5))
    elif kind == "check":
        _ln(p, (-5, 0.5), (-1.5, 4), (5, -3.5))
    elif kind == "search":
        p.drawEllipse(QPointF(-1.5, -1.5), 5, 5)
        _ln(p, (2.3, 2.3), (6.5, 6.5))
    elif kind == "paste":
        p.drawRoundedRect(QRectF(-5.5, -6.5, 11, 14), 1.8, 1.8)
        p.drawRoundedRect(QRectF(-2.5, -8, 5, 3.4), 1.2, 1.2)
        _ln(p, (-2.6, 0), (2.6, 0))
        _ln(p, (-2.6, 3.4), (1.2, 3.4))
    elif kind == "link":
        p.drawRoundedRect(QRectF(-8, -3.2, 9, 6.4), 3.2, 3.2)
        p.drawRoundedRect(QRectF(-1, -3.2, 9, 6.4), 3.2, 3.2)
    elif kind == "wifi":
        for r in (3.5, 7, 10.5):
            p.drawArc(QRectF(-r, 6 - r, 2 * r, 2 * r), 50 * 16, 80 * 16)
        p.drawPoint(QPointF(0, 6))
    elif kind == "qr":
        for qx, qy in ((-7, -7), (1.5, -7), (-7, 1.5)):
            p.drawRect(QRectF(qx, qy, 5.5, 5.5))
        p.drawPoint(QPointF(3, 3))
        p.drawPoint(QPointF(6.5, 6.5))
        p.drawPoint(QPointF(3, 6.5))
        p.drawPoint(QPointF(6.5, 3))
    p.restore()


def alpha(name, a):
    c = QColor(T[name])
    c.setAlpha(a)
    return c


class IconButton(QPushButton):
    def __init__(self, kind, parent=None, size=(34, 30), tip="", bar=False):
        super().__init__(parent)
        self.kind = kind
        self.bar = bar
        self.setFixedSize(*size)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFlat(True)
        if tip:
            self.setToolTip(tip)

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        hot = self.underMouse()
        if hot:
            p.setPen(Qt.PenStyle.NoPen)
            if self.bar:
                p.setBrush(qc("close") if self.kind == "close" else QColor(255, 255, 255, 50))
            else:
                p.setBrush(qc("close") if self.kind == "close" else qc("hover"))
            p.drawRoundedRect(QRectF(self.rect()).adjusted(1, 1, -1, -1), 7, 7)
        if self.bar:
            col = QColor("#FFFFFF")
        elif self.kind == "close" and hot:
            col = QColor("#FFFFFF")
        else:
            col = qc("accent") if hot else qc("muted")
        kind = self.kind
        if kind == "max" and self.window().isMaximized():
            kind = "restore"
        draw_glyph(p, kind, QPointF(self.width() / 2.0, self.height() / 2.0), col, 1.6, 1.0)
        p.end()


class TitleBar(QWidget):
    H = 44

    def __init__(self, win):
        super().__init__()
        self.win = win
        self._drag = None
        self.setFixedHeight(self.H)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(16, 0, 8, 0)
        lay.setSpacing(2)
        self.logo = QLabel()
        icon = win.app_icon
        if not icon.isNull():
            self.logo.setPixmap(icon.pixmap(24, 24))
        self.title = QLabel(APP_TITLE)
        self.title.setFont(pill_font(11.5, True))
        self.title.setStyleSheet("color:#FFFFFF;")
        lay.addWidget(self.logo)
        lay.addSpacing(8)
        lay.addWidget(self.title)
        lay.addStretch(1)
        self.mn = IconButton("min", size=(44, 32), tip=tr("minimize"), bar=True)
        self.mn.clicked.connect(lambda *_: win.minimize())
        self.mx = IconButton("max", size=(44, 32), tip=tr("maximize"), bar=True)
        self.mx.clicked.connect(lambda *_: win.toggle_max())
        self.cl = IconButton("close", size=(44, 32), bar=True)
        self.cl.clicked.connect(lambda *_: win.close())
        for b in (self.mn, self.mx, self.cl):
            lay.addWidget(b)

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = 0 if getattr(self.win, "maxed", False) else RADIUS
        g = QLinearGradient(0, 0, self.width(), 0)          # teal -> deep teal, like the app icon
        g.setColorAt(0.0, QColor("#17CDBB"))
        g.setColorAt(1.0, QColor("#08968F"))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(g)
        p.drawPath(round_path(QRectF(self.rect()), r, r, 0, 0))
        p.setBrush(QColor(255, 255, 255, 46))               # soft white tile behind the logo
        p.drawRoundedRect(QRectF(self.logo.geometry()).adjusted(-3, -3, 3, 3), 8, 8)
        p.end()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton and not self.win.isMaximized():
            self._drag = e.globalPosition().toPoint() - self.window().frameGeometry().topLeft()

    def mouseMoveEvent(self, e):
        d = self._drag
        if d is not None and e.buttons() & Qt.MouseButton.LeftButton:
            self.window().move(e.globalPosition().toPoint() - d)

    def mouseReleaseEvent(self, _e):
        self._drag = None

    def mouseDoubleClickEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self.win.toggle_max()


class NavButton(QWidget):
    def __init__(self, win, glyph, label, index):
        super().__init__()
        self.win, self.glyph, self.label, self.index = win, glyph, label, index
        self.hot = False
        self.setFixedHeight(42)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def enterEvent(self, _e):
        self.hot = True
        self.update()

    def leaveEvent(self, _e):
        self.hot = False
        self.update()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self.win.goto(self.index)

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        on = self.win.stack.currentIndex() == self.index
        r = QRectF(self.rect()).adjusted(0, 1, 0, -1)
        if on or self.hot:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc("accent_bg") if on else qc("hover"))
            p.drawRoundedRect(r, 10, 10)
        col = qc("accent_text") if on else qc("muted")
        draw_glyph(p, self.glyph, QPointF(26, self.height() / 2.0), col, 1.7, 1.15)
        p.setPen(col)
        p.setFont(pill_font(10, on))
        fm = QFontMetrics(p.font())
        p.drawText(QRectF(48, 0, self.width() - 56, self.height()), Qt.AlignmentFlag.AlignVCenter
                   | Qt.AlignmentFlag.AlignLeft, fm.elidedText(self.label, Qt.TextElideMode.ElideRight,
                                                                self.width() - 56))
        p.end()


class FitScroll(QScrollArea):
    """A scroll area whose page is always as tall as its content needs.

    Qt can under-estimate the height of word-wrapped text inside a scroll area (it depends on font and screen
    scaling), which leaves the last options cut off below the end of the scroll range.  The height is worked
    out for the real width here, with a little room at the bottom."""
    PAD = 28

    def __init__(self):
        super().__init__()
        self.setWidgetResizable(True)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._fit()

    def showEvent(self, e):
        super().showEvent(e)
        QTimer.singleShot(0, self._fit)

    def _fit(self):
        w = self.widget()
        lay = w.layout() if w is not None else None
        if lay is None:
            return
        width = max(200, self.viewport().width() - 2)
        need = lay.totalMinimumSize().height()
        if lay.hasHeightForWidth():
            need = max(need, lay.totalHeightForWidth(width))
        need = max(need, lay.totalSizeHint().height()) + self.PAD
        if w.minimumHeight() != need:
            w.setMinimumHeight(need)


class ToggleSwitch(QWidget):
    """A small on / off pill."""
    toggled = Signal(bool)

    def __init__(self, on=False):
        super().__init__()
        self.on = bool(on)
        self.setFixedSize(42, 24)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def setChecked(self, v):
        if bool(v) != self.on:
            self.on = bool(v)
            self.update()

    def isChecked(self):
        return self.on

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self.on = not self.on
            self.update()
            self.toggled.emit(self.on)

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(qc("accent") if self.on else qc("ring_off"))
        p.drawRoundedRect(QRectF(1, 2, self.width() - 2, self.height() - 4), 10, 10)
        p.setBrush(QColor("#FFFFFF"))
        x = self.width() - 13 if self.on else 13
        p.drawEllipse(QPointF(x, self.height() / 2.0), 8, 8)
        p.end()


KIND_KEYS = {"wifi": "k_wifi", "ethernet": "k_ethernet", "mobile": "k_mobile", "vpn": "k_vpn",
             "virtual": "k_virtual", "other": "k_other"}


def adapter_label(a):
    st = tr("ad_up") if a["up"] else (tr("ad_off") if a["status"].lower() == "disabled" else tr("ad_down"))
    parts = [a["name"], tr(KIND_KEYS.get(a["kind"], "k_other"))]
    if a["usb"]:
        parts.append(tr("ad_usb"))
    parts.append(st)
    if a["ipv4"]:
        parts.append(a["ipv4"][0])
    return " · ".join(parts)


class StatusLine(QWidget):
    """A coloured dot followed by one line of status text."""

    def __init__(self):
        super().__init__()
        self.text, self.level = "", "muted"
        self.setFixedHeight(18)

    def set(self, text, level):
        if (text, level) != (self.text, self.level):
            self.text, self.level = text, level
            self.setToolTip(text)                       # the full text when it is cut short
            self.update()

    def paintEvent(self, _e):
        col = qc({"ok": "ok", "warn": "warn", "bad": "bad"}.get(self.level, "faint"))
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(col)
        p.drawEllipse(QPointF(5, self.height() / 2.0), 3.2, 3.2)
        p.setPen(col)
        f = pill_font(8.5, True)
        p.setFont(f)
        p.drawText(QRectF(15, 0, self.width() - 15, self.height()),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                   QFontMetrics(f).elidedText(self.text, Qt.TextElideMode.ElideRight, self.width() - 15))
        p.end()


class InfoRow(QWidget):
    """One line: small icon, a muted label and the adapter name."""

    def __init__(self, label):
        super().__init__()
        self.label, self.value, self.kind = label, "", "wifi"
        self.setFixedHeight(24)

    def set(self, value, kind):
        if (value, kind) != (self.value, self.kind):
            self.value, self.kind = value, kind
            self.setToolTip(value)
            self.update()

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        h = self.height() / 2.0
        draw_glyph(p, self.kind, QPointF(9, h), qc("faint"), 1.5, 0.62)
        f = pill_font(8.5)
        p.setFont(f)
        p.setPen(qc("faint"))
        p.drawText(QRectF(24, 0, 50, self.height()), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                   self.label)
        f2 = pill_font(9, True)
        p.setFont(f2)
        p.setPen(qc("text") if self.value else qc("faint"))
        w = self.width() - 74
        p.drawText(QRectF(74, 0, w, self.height()), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                   QFontMetrics(f2).elidedText(self.value or "-", Qt.TextElideMode.ElideRight, w))
        p.end()


class ShareBox(QWidget):
    """Sidebar box under About: share VPN internet. Title + status, input / output, switch, settings."""

    def __init__(self, win):
        super().__init__()
        self.win = win
        self.on = False
        self.level = "muted"
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 14, 14, 12)
        lay.setSpacing(0)
        head = QHBoxLayout()
        head.setSpacing(10)
        self.logo = GlyphBox("wifi", 36)
        head.addWidget(self.logo, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(3)
        self.title = QLabel(tr("sh_box_title"))
        self.title.setFont(pill_font(9.5, True))
        self.title.setWordWrap(True)
        self.status = StatusLine()
        col.addWidget(self.title)
        col.addWidget(self.status)
        head.addLayout(col, 1)
        lay.addLayout(head)
        lay.addSpacing(10)
        lay.addWidget(HairLine(70))
        lay.addSpacing(6)
        self.row_in = InfoRow(tr("sh_row_in"))
        self.row_out = InfoRow(tr("sh_row_out"))
        lay.addWidget(self.row_in)
        lay.addWidget(self.row_out)
        lay.addSpacing(8)
        bottom = QHBoxLayout()
        bottom.setSpacing(8)
        self.sw = ToggleSwitch(bool(win.b.cfg.get("share_on")))
        self.sw.toggled.connect(win.share_toggle)
        bottom.addWidget(self.sw)
        bottom.addStretch(1)
        self.more = QPushButton(tr("sh_settings"))
        self.more.setCursor(Qt.CursorShape.PointingHandCursor)
        self.more.setStyleSheet("padding:4px 14px; font-size:8.5pt;")
        self.more.clicked.connect(lambda: win.goto(5))
        bottom.addWidget(self.more)
        lay.addLayout(bottom)
        self.refresh()

    def _kind(self, name):
        ad = next((a for a in self.win.b.share.adapters if a["name"] == name), None)
        return "wifi" if not ad or ad["kind"] != "ethernet" else "link"

    def refresh(self):
        b = self.win.b
        key, kw, lvl = b.share.status()
        self.level, self.on = lvl, b.share.state == "on"
        self.status.set(tr(key, **kw), lvl)
        self.sw.setChecked(bool(b.cfg.get("share_on")))
        self.sw.setEnabled(b.share.state != "stopping")
        a = b.cfg.get("share_in") or ""
        o = a if b.cfg.get("share_same") else (b.cfg.get("share_out") or "")
        self.row_in.set(a, self._kind(a))
        self.row_out.set(o, self._kind(o))
        self.update()

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        edge = {"ok": "accent", "bad": "bad"}.get(self.level, "border")
        p.setBrush(qc("panel"))
        p.setPen(QPen(qc(edge), 1))
        p.drawRoundedRect(r, 14, 14)
        p.end()


class Sidebar(QWidget):
    W = 200

    def __init__(self, win):
        super().__init__()
        self.setFixedWidth(self.W)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 16, 12, 12)
        lay.setSpacing(4)
        self.nav = []
        for glyph, label, idx in (("home", tr("nav_home"), 0), ("folder", tr("nav_file"), 3),
                                  ("stats", tr("stats"), 2), ("gear", tr("settings"), 1),
                                  ("info", tr("about"), 4)):
            b = NavButton(win, glyph, label, idx)
            self.nav.append(b)
            lay.addWidget(b)
        lay.addSpacing(8)
        self.share_box = ShareBox(win)
        lay.addWidget(self.share_box)
        lay.addStretch(1)
        self.ver = QLabel(tr("version_line", v=APP_VERSION))
        self.ver.setStyleSheet("color:%s; font-size:8pt;" % T["faint"])
        self.ver.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.ver)

    def refresh(self):
        for b in self.nav:
            b.update()

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = 0 if getattr(self.window(), "maxed", False) else RADIUS
        p.setPen(QPen(qc("border"), 1))
        p.setBrush(qc("panel"))
        p.drawPath(round_path(QRectF(self.rect()).adjusted(0.5, -0.5, -0.5, -0.5), 0, 0, 0, r))
        p.end()


class HairLine(QWidget):
    """A very thin horizontal line that fades out at both ends."""

    def __init__(self, strength=110):
        super().__init__()
        self.strength = strength
        self.setFixedHeight(1)

    def paintEvent(self, _e):
        p = QPainter(self)
        g = QLinearGradient(0, 0, self.width(), 0)
        g.setColorAt(0.0, alpha("accent", 0))
        g.setColorAt(0.5, alpha("accent", self.strength))
        g.setColorAt(1.0, alpha("accent", 0))
        p.fillRect(self.rect(), g)
        p.end()


class RootFrame(QFrame):
    """The panel itself: flat rounded background with a fine outline."""

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        rad = 0 if getattr(self.window(), "maxed", False) else RADIUS
        p.setPen(QPen(qc("border"), 1))
        p.setBrush(qc("bg"))
        p.drawRoundedRect(r, rad, rad)
        p.end()


class GlyphBox(QWidget):
    """A rounded accent square holding one icon."""

    def __init__(self, kind, size=40):
        super().__init__()
        self.kind = kind
        self.setFixedSize(size, size)

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(qc("accent_bg"))
        p.drawRoundedRect(QRectF(self.rect()), 10, 10)
        draw_glyph(p, self.kind, QPointF(self.width() / 2.0, self.height() / 2.0), qc("accent"), 1.7,
                   self.width() / 30.0)
        p.end()


class ActionCard(QFrame):
    """A clickable card: icon, title, subtitle, chevron."""

    def __init__(self, kind, title, sub, fn):
        super().__init__()
        self.fn = fn
        self.setObjectName("card")
        self.setFixedHeight(68)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(16, 10, 16, 10)
        lay.setSpacing(14)
        lay.addWidget(GlyphBox(kind, 44))
        box = QVBoxLayout()
        box.setSpacing(2)
        t = QLabel(title)
        t.setFont(pill_font(10.5, True))
        s = QLabel(sub)
        s.setWordWrap(True)
        s.setStyleSheet("color:%s; font-size:8.5pt;" % T["muted"])
        box.addWidget(t)
        box.addWidget(s)
        lay.addLayout(box, 1)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self.fn()


def lerp_c(a, b, t):
    return QColor(int(a.red() + (b.red() - a.red()) * t), int(a.green() + (b.green() - a.green()) * t),
                  int(a.blue() + (b.blue() - a.blue()) * t), int(a.alpha() + (b.alpha() - a.alpha()) * t))


class Hero(QFrame):
    """Left card: big shield button, status text and the Connect / Disconnect button."""
    H = 250

    def __init__(self, win):
        super().__init__()
        self.setObjectName("card")
        self.win = win
        self.setFixedHeight(self.H)
        self.setMinimumWidth(290)
        self.setMouseTracking(True)
        self.pill = QRect()
        self._sig, self._from, self._to, self._t = None, None, None, 1.0
        self.anim = QVariantAnimation(self)
        self.anim.setDuration(380)
        self.anim.setStartValue(0.0)
        self.anim.setEndValue(1.0)
        self.anim.setEasingCurve(QEasingCurve.Type.InOutCubic)
        self.anim.valueChanged.connect(self._step)
        self.spin = QTimer(self)
        self.spin.timeout.connect(self._tick)
        self.spin.start(50)

    def _tick(self):
        b = self.win.b
        if b.state == "busy" or b.recovering:
            self.update()

    def _step(self, v):
        self._t = float(v)
        self.update()

    def _layout(self):
        cx = self.width() / 2.0
        self.pill = QRect(int(cx - 100), self.H - 62, 200, 40)
        return QPointF(cx, 82.0), 56.0

    def style_for(self, st, rec):
        none = QColor(0, 0, 0, 0)
        if st == "on" and not rec:
            return {"live": QColor(T["ok"]), "glow": 60.0, "arc_busy": 0.0, "ring": alpha("ok", 110),
                    "top": QColor(T["ok"]).lighter(112), "bot": QColor(T["ok"]).darker(108),
                    "fg": QColor("#FFFFFF"), "status": QColor(T["ok"]), "btop": QColor("#F0646A"),
                    "bbot": QColor("#D63D45"), "bfg": QColor("#FFFFFF"), "edge": none}
        if st == "busy" or rec:
            return {"live": QColor(T["accent"]), "glow": 0.0, "arc_busy": 1.0, "ring": alpha("accent", 90),
                    "top": QColor(T["accent_bg"]), "bot": QColor(T["accent_bg"]), "fg": QColor(T["accent"]),
                    "status": QColor(T["muted"]), "btop": QColor(T["panel2"]), "bbot": QColor(T["panel2"]),
                    "bfg": QColor(T["muted"]), "edge": alpha("border", 255)}
        return {"live": QColor(T["accent"]), "glow": 0.0, "arc_busy": 0.0, "ring": alpha("accent", 70),
                "top": QColor(T["accent_bg"]), "bot": lerp_c(QColor(T["accent_bg"]), QColor(T["accent"]), 0.16),
                "fg": QColor(T["accent"]), "status": QColor(T["text"]),
                "btop": QColor(T["accent"]).lighter(108), "bbot": QColor(T["accent"]).darker(108),
                "bfg": QColor(T["btn_text"]), "edge": none}

    def _current(self):
        if self._from is None or self._t >= 1.0:
            return self._to
        out = {}
        for k, v in self._to.items():
            f = self._from[k]
            out[k] = lerp_c(f, v, self._t) if isinstance(v, QColor) else f + (v - f) * self._t
        return out

    def blended(self):
        b = self.win.b
        sig = (b.state, bool(b.recovering), T["name"])
        if sig != self._sig:
            new = self.style_for(b.state, bool(b.recovering))
            if self._to is None or self._sig is None or self._sig[2] != T["name"]:
                self._from, self._to, self._t = None, new, 1.0
            else:
                self._from, self._to, self._t = self._current(), new, 0.0
                self.anim.stop()
                self.anim.start()
            self._sig = sig
        return self._current()

    def paintEvent(self, e):
        super().paintEvent(e)
        b = self.win.b
        st = b.state
        rec = bool(b.recovering)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        c, R = self._layout()
        S = self.blended()
        live = S["live"]
        if S["glow"] > 1:
            g = QRadialGradient(c, R + 30)
            g.setColorAt(0.6, QColor(live.red(), live.green(), live.blue(), int(S["glow"])))
            g.setColorAt(1.0, QColor(live.red(), live.green(), live.blue(), 0))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(g)
            p.drawEllipse(c, R + 30, R + 30)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(S["ring"], 2))
        p.drawEllipse(c, R + 9, R + 9)
        g = QLinearGradient(c.x(), c.y() - R, c.x(), c.y() + R)
        g.setColorAt(0, S["top"])
        g.setColorAt(1, S["bot"])
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(g)
        p.drawEllipse(c, R, R)
        if S["arc_busy"] > 0.01:
            col = QColor(live)
            col.setAlpha(int(255 * S["arc_busy"]))
            pen = QPen(col, 4)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            ang = int(time.time() * 300) % 360
            p.drawArc(QRectF(c.x() - R - 9, c.y() - R - 9, 2 * R + 18, 2 * R + 18), -ang * 16, 100 * 16)
        draw_glyph(p, "shield", c, S["fg"], 2.2, 3.6)
        if rec:
            title = tr("reconnecting")
        else:
            title = {"on": tr("connected"), "busy": tr("connecting"), "off": tr("not_connected")}[st]
        p.setPen(S["status"])
        p.setFont(pill_font(12.5, True))
        p.drawText(QRectF(10, c.y() + R + 14, self.width() - 20, 28), Qt.AlignmentFlag.AlignCenter, title)
        pr = QRectF(self.pill)
        if st == "busy" or rec:
            label = tr("connecting") if not rec else tr("reconnecting")
        elif st == "on":
            label = tr("disconnect")
        else:
            label = tr("connect")
        g = QLinearGradient(pr.topLeft(), pr.bottomLeft())
        g.setColorAt(0, S["btop"])
        g.setColorAt(1, S["bbot"])
        p.setPen(QPen(S["edge"], 1))
        p.setBrush(QBrush(g))
        p.drawRoundedRect(pr.adjusted(0.5, 0.5, -0.5, -0.5), 10, 10)
        p.setPen(S["bfg"])
        p.setFont(pill_font(10.5, True))
        p.drawText(pr, Qt.AlignmentFlag.AlignCenter, label)
        p.end()

    def _hit(self, pos):
        c, R = self._layout()
        d = pos - c
        return self.pill.contains(pos.toPoint()) or (d.x() ** 2 + d.y() ** 2) <= R * R

    def mouseMoveEvent(self, e):
        self.setCursor(Qt.CursorShape.PointingHandCursor if self._hit(e.position())
                       else Qt.CursorShape.ArrowCursor)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton and self._hit(e.position()):
            self.win.b.power()


class InfoCard(QFrame):
    """Right card: server, exit IP, connection time, ping and traffic."""

    def __init__(self, win):
        super().__init__()
        self.setObjectName("card")
        self.win = win
        self.setFixedHeight(Hero.H)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update)
        self.timer.start(1000)

    def paintEvent(self, e):
        super().paintEvent(e)
        b = self.win.b
        on = b.state == "on" and not b.recovering
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        W = self.width()
        link = (b.conn or b.sel or (None, None))[1]
        info = b.get_info(link) if link else None
        rows = [("server", tr("info_server")), ("globe", tr("info_ip")), ("clock", tr("info_time")),
                ("signal", tr("info_ping")), ("updown", tr("info_traffic"))]
        pad = 8
        rh = (self.height() - 2 * pad) / float(len(rows))
        left = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        for i, (glyph, label) in enumerate(rows):
            y = pad + i * rh
            box = QRectF(20, y + (rh - 34) / 2.0, 34, 34)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc("accent_bg"))
            p.drawRoundedRect(box, 9, 9)
            draw_glyph(p, glyph, box.center(), qc("accent"), 1.6, 1.0)
            p.setPen(qc("muted"))
            p.setFont(pill_font(8))
            p.drawText(QRectF(68, y + 5, W - 86, 14), left, label)
            vx = 68.0
            col = qc("text")
            if glyph == "server":
                if info:
                    code, clean = parse_country(info["name"])
                    draw_flag(p, QRectF(vx, y + 22, 22, 15), code)
                    vx += 30
                    txt = clean
                else:
                    txt = "—"
            elif glyph == "globe":
                txt = ("%s  %s" % (b.exit_ip, b.exit_loc or "")).strip() if (on and b.exit_ip) else \
                    ("…" if on else "—")
            elif glyph == "clock":
                sec = int(time.time() - b.t0) if on else 0
                txt = "%02d:%02d:%02d" % (sec // 3600, sec // 60 % 60, sec % 60) if on else "--:--:--"
            elif glyph == "signal":
                if on and b.cur_ping is not None:
                    ms = int(b.cur_ping)
                    txt = "%d ms" % ms
                    col = qc("ok") if ms < 300 else qc("warn") if ms < 800 else qc("bad")
                else:
                    txt = "—"
            else:
                txt = "↓ %s   ↑ %s" % (fmt_rate(b.down_rate), fmt_rate(b.up_rate)) if on else "—"
            if txt == "—" or txt == "--:--:--":
                col = qc("faint")
            p.setPen(col)
            p.setFont(pill_font(10.5, True))
            fm = QFontMetrics(p.font())
            p.drawText(QRectF(vx, y + 19, W - vx - 18, 20), left,
                       fm.elidedText(txt, Qt.TextElideMode.ElideRight, int(W - vx - 18)))
            if i < len(rows) - 1:
                p.setPen(QPen(alpha("border", 200), 1))
                p.drawLine(QPointF(20, y + rh), QPointF(W - 20, y + rh))
        p.end()


class EventLog(QFrame):
    """Compact activity log: a slim card with the latest events."""

    ROWS = 4

    def __init__(self, win):
        super().__init__()
        self.win = win
        self.setFixedHeight(124)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip(tr("click_copy"))

    def full_text(self):
        """Every event as plain, complete text (nothing elided)."""
        lines = []
        for hhmm, key, kw, _lvl in self.win.b.events:
            kw = dict(kw)
            if "why" in kw:
                kw["why"] = tr(kw["why"])
            if "top" in kw:
                kw["top"] = fmt_top(kw["top"])
            lines.append("%s  %s" % (hhmm, tr(key, **kw)))
        return "\n".join(lines)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            QApplication.clipboard().setText(self.full_text())
            self.win.b.say("t_copied")

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        rtl = self.isRightToLeft()
        lead = Qt.AlignmentFlag.AlignRight if rtl else Qt.AlignmentFlag.AlignLeft
        W, Hh = self.width(), self.height()
        card = QRectF(0.5, 0.5, W - 1, Hh - 1)
        p.setBrush(alpha("panel", 235))
        g = QLinearGradient(card.topLeft(), card.bottomRight())
        g.setColorAt(0, alpha("accent", 120))
        g.setColorAt(0.5, alpha("border", 150))
        g.setColorAt(1, alpha("border", 90))
        p.setPen(QPen(QBrush(g), 1))
        p.drawRoundedRect(card, 14, 14)

        def X(x, w):
            return W - x - w if rtl else x
        # header
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(qc("accent"))
        p.drawRoundedRect(QRectF(X(14, 3), 12, 3, 12), 1.5, 1.5)
        p.setFont(pill_font(8.5, True))
        p.setPen(qc("muted"))
        p.drawText(QRect(X(24, 160), 8, 160, 20), lead | Qt.AlignmentFlag.AlignVCenter, tr("activity"))
        ev = list(self.win.b.events)
        p.setPen(qc("faint"))
        p.setFont(pill_font(8))
        trail = Qt.AlignmentFlag.AlignLeft if rtl else Qt.AlignmentFlag.AlignRight
        p.drawText(QRect(X(W - 74, 60), 8, 60, 20), trail | Qt.AlignmentFlag.AlignVCenter, str(len(ev)))
        hl = QLinearGradient(14, 0, W - 14, 0)
        hl.setColorAt(0, alpha("accent", 0))
        hl.setColorAt(0.5, alpha("accent", 90))
        hl.setColorAt(1, alpha("accent", 0))
        p.fillRect(QRectF(14, 31, W - 28, 1), hl)
        if not ev:
            p.setPen(qc("faint"))
            p.setFont(pill_font(9))
            p.drawText(QRect(0, 34, W, Hh - 40), Qt.AlignmentFlag.AlignCenter, tr("no_events"))
            p.end()
            return
        for i, (hhmm, key, kw, level) in enumerate(reversed(ev[-self.ROWS:])):
            y = 38 + i * 20
            kw = dict(kw)
            if "why" in kw:
                kw["why"] = tr(kw["why"])
            if "top" in kw:
                kw["top"] = fmt_top(kw["top"])
            col = {"ok": qc("ok"), "warn": qc("warn")}.get(level, qc("faint"))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(col)
            p.drawEllipse(QPointF(X(16, 6) + 3, y + 10), 3, 3)
            p.setFont(pill_font(8))
            p.setPen(qc("faint"))
            p.drawText(QRect(X(28, 38), y, 38, 20), lead | Qt.AlignmentFlag.AlignVCenter, hhmm)
            p.setFont(pill_font(8.5))
            p.setPen(qc("text") if i == 0 else qc("muted"))
            fm = QFontMetrics(p.font())
            tw = W - 76 - 14
            p.drawText(QRect(X(68, tw), y, tw, 20), lead | Qt.AlignmentFlag.AlignVCenter,
                       fm.elidedText(tr(key, **kw), Qt.TextElideMode.ElideRight, tw))
        p.end()


def fmt_rate(kb):
    return "%.1f MB/s" % (kb / 1024.0) if kb >= 1024 else "%.0f KB/s" % kb


class TrafficCard(QFrame):
    def __init__(self, win, kind):
        super().__init__()
        self.win, self.kind = win, kind
        self.setObjectName("card")
        self.setFixedHeight(78)

    def paintEvent(self, e):
        super().paintEvent(e)
        b = self.win.b
        down = self.kind == "down"
        hist = list(b.down_hist if down else b.up_hist)
        rate = b.down_rate if down else b.up_rate
        total = b.total_down if down else b.total_up
        col = qc("accent") if down else qc("ok")
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        rtl = self.isRightToLeft()
        lead = Qt.AlignmentFlag.AlignRight if rtl else Qt.AlignmentFlag.AlignLeft
        r = self.rect().adjusted(12, 8, -12, -8)
        p.setPen(qc("muted"))
        p.setFont(pill_font(9))
        p.drawText(r, lead | Qt.AlignmentFlag.AlignTop, tr("download" if down else "upload"))
        p.setPen(qc("text"))
        p.setFont(pill_font(11, True))
        p.drawText(QRect(r.x(), r.y() + 16, r.width(), 22), lead | Qt.AlignmentFlag.AlignVCenter, fmt_rate(rate))
        p.setPen(qc("faint"))
        p.setFont(pill_font(8.5))
        p.drawText(QRect(r.x(), r.y() + 38, r.width(), 18), lead | Qt.AlignmentFlag.AlignVCenter, fmt_bytes(total))
        # sparkline on the trailing side
        sw, sh = 70, 30
        x0 = r.x() if rtl else r.right() - sw
        y0 = r.y() + 8
        mx = max(max(hist), 1.0)
        pts = [QPointF(x0 + i * sw / max(len(hist) - 1, 1), y0 + sh - (v / mx) * sh) for i, v in enumerate(hist)]
        if len(pts) > 1:
            path = QPainterPath(pts[0])
            for q in pts[1:]:
                path.lineTo(q)
            pen = QPen(col, 1.6)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(path)
        p.end()


# ====================================================================== server list
class ServerModel(QAbstractListModel):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.rows = []

    def rebuild(self):
        b = self.win.b
        rows = []
        q = self.win.query.strip().lower()
        flt = self.win.flt
        filtering = bool(q) or flt != "all"
        for g in b.cfg["groups"]:
            links = g["links"]
            if filtering:
                keep = []
                for l in links:
                    if not b.is_real(l):
                        continue
                    info = b.get_info(l)
                    code, clean = parse_country(info["name"])
                    if q and q not in (clean + " " + info["name"] + " " + (code or "")).lower():
                        continue
                    if flt == "alive" and b.pings.get(l, -1) < 0:
                        continue
                    if flt not in ("all", "alive") and (code or "") != flt:
                        continue
                    keep.append(l)
                links = keep
                if not links:
                    continue
            rows.append(("group", g["id"], None))
            if g["id"] in self.win.collapsed and not filtering:
                continue
            for l in links:
                rows.append(("srv", g["id"], l))
        view = getattr(self.win, "view", None)
        if rows == self.rows:
            if view is not None:
                view.viewport().update()
            return
        sb = view.verticalScrollBar() if view is not None else None
        keep = sb.value() if sb is not None else 0
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()
        if sb is not None:
            def restore(v=keep):
                try:
                    self.win.view.verticalScrollBar().setValue(v)
                except (RuntimeError, AttributeError):
                    pass
            QTimer.singleShot(0, restore)

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.UserRole and 0 <= index.row() < len(self.rows):
            return self.rows[index.row()]
        return None


HDR_H, ROW_H, INFO_H = 36, 32, 24


class ServerDelegate(QStyledItemDelegate):
    def __init__(self, win):
        super().__init__()
        self.win = win

    def sizeHint(self, option, index):
        row = index.data(Qt.ItemDataRole.UserRole)
        if row is None:
            return QSize(10, ROW_H)
        if row[0] == "group":
            return QSize(10, HDR_H)
        return QSize(10, ROW_H if self.win.b.is_real(row[2]) else INFO_H)

    # ---- geometry shared by painting and hit testing
    def pills(self, rect, g):
        b = self.win.b
        keys = ["test", "report"]
        if g.get("url") or g.get("free") or len(g["links"]) > 1:
            keys.append("sort")
        if g.get("free"):
            keys.append("dead")
        if g.get("url"):
            keys += ["update", "edit"]
        keys.append("delete")
        labels = {"test": tr("test"), "report": tr("report"), "sort": tr("sort"), "dead": tr("dead"), "update": tr("update"),
                  "edit": tr("edit"), "delete": tr("delete")}
        prog = b.test_prog.get(g["id"])
        if prog:
            labels["test"] = "%d/%d" % (prog[0], prog[1])
        fm = QFontMetrics(pill_font(7.5))
        out, off = [], 0
        y = rect.y() + (rect.height() - 18) // 2
        for k in keys:
            w = fm.horizontalAdvance(labels[k]) + 14
            out.append((k, labels[k], QRect(rect.right() - 12 - off - w + 1, y, w, 18)))
            off += w + 4
        return out

    def check_rect(self, rect):
        return QRect(rect.x() + 12, rect.y() + (rect.height() - 16) // 2, 16, 16)

    def paint(self, p, option, index):
        row = index.data(Qt.ItemDataRole.UserRole)
        if row is None:
            return
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        rect = option.rect
        if row[0] == "group":
            self.paint_group(p, rect, self.win.b.find_group(row[1]))
        else:
            self.paint_server(p, rect, row[1], row[2])
        p.restore()

    def paint_group(self, p, rect, g):
        if not g:
            return
        b = self.win.b
        left = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        p.fillRect(rect, qc("panel2"))
        p.setPen(QPen(alpha("border", 200), 1))
        p.drawLine(rect.x(), rect.bottom(), rect.right(), rect.bottom())
        cy = rect.y() + rect.height() / 2.0
        draw_glyph(p, "chev_r" if g["id"] in self.win.collapsed else "chev_d", QPointF(rect.x() + 20, cy),
                   qc("muted"), 1.6, 0.9)
        pills = self.pills(rect, g)
        stop = (min(r.left() for _k, _t, r in pills) if pills else rect.right()) - 10
        x = rect.x() + 34
        name = tr("manual") if g.get("manual") else g["name"]
        n = len(b.real_links(g))
        p.setFont(pill_font(9.5, True))
        fm = QFontMetrics(p.font())
        head = "%s  ·  %d" % (name, n)
        head = fm.elidedText(head, Qt.TextElideMode.ElideRight, max(40, int((stop - x) * 0.6)))
        hw = fm.horizontalAdvance(head)
        p.setPen(qc("text"))
        p.drawText(QRectF(x, rect.y(), hw + 4, rect.height()), left, head)
        sub = []
        if g.get("total"):
            sub.append("%s / %s" % (fmt_bytes(g.get("used") or 0), fmt_bytes(g["total"])))
        if g.get("expire"):
            try:
                sub.append(tr("expires") + " " + time.strftime("%Y-%m-%d", time.localtime(g["expire"])))
            except (OverflowError, OSError, ValueError):
                pass
        sx = x + hw + 12
        if sub and stop - sx > 60:
            p.setFont(pill_font(7.5))
            p.setPen(qc("muted"))
            fm2 = QFontMetrics(p.font())
            p.drawText(QRectF(sx, rect.y(), stop - sx, rect.height()), left,
                       fm2.elidedText("  ·  ".join(sub), Qt.TextElideMode.ElideRight, int(stop - sx)))
        p.setFont(pill_font(7.5))
        for k, label, r in pills:
            danger = k == "delete"
            base = T["bad"] if danger else T["accent"]
            c = QColor(base)
            c.setAlpha(16)
            e = QColor(base)
            e.setAlpha(110)
            p.setPen(QPen(e, 0.9))
            p.setBrush(c)
            p.drawRoundedRect(QRectF(r).adjusted(0.5, 0.5, -0.5, -0.5), 9, 9)
            p.setPen(qc("bad") if danger else qc("accent_text"))
            p.drawText(r, Qt.AlignmentFlag.AlignCenter, label)

    def paint_server(self, p, rect, gid, link):
        b = self.win.b
        info = b.get_info(link)
        if not info:
            return
        left = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        right = Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        if info.get("info"):
            p.setPen(qc("muted"))
            p.setFont(pill_font(8))
            fm = QFontMetrics(p.font())
            p.drawText(rect.adjusted(14, 0, -14, 0), left,
                       fm.elidedText(info["name"], Qt.TextElideMode.ElideRight, rect.width() - 28))
            return
        g = b.find_group(gid)
        selected = b.sel == (gid, link)
        connected = b.state == "on" and b.conn == (gid, link)
        if selected:
            p.fillRect(rect, qc("accent_bg"))
            p.fillRect(QRect(rect.x(), rect.y() + 4, 3, rect.height() - 8), qc("accent"))
        elif self.win.hover_row == (gid, link):
            p.fillRect(rect, qc("hover"))
        p.setPen(QPen(alpha("border", 150), 1))
        p.drawLine(rect.x() + 12, rect.bottom(), rect.right() - 12, rect.bottom())
        cy = rect.y() + rect.height() / 2.0
        x = rect.x() + 14
        end = rect.right() - 14
        if g and g.get("free"):
            cr = self.check_rect(rect)
            on = (gid, link) in b.checked
            p.setPen(QPen(qc("accent") if on else qc("faint"), 1.3))
            p.setBrush(qc("accent") if on else Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(QRectF(cr).adjusted(1, 1, -1, -1), 4, 4)
            if on:
                draw_glyph(p, "check", QPointF(cr.center().x() + 0.5, cr.center().y()), qc("btn_text"), 2.0, 0.9)
            x += 26
        code, clean = parse_country(info["name"])
        fw, fh = 22, 15
        draw_flag(p, QRectF(x, cy - fh / 2.0, fw, fh), code)
        if connected:
            p.setPen(QPen(qc("panel"), 1.6))
            p.setBrush(qc("ok"))
            p.drawEllipse(QPointF(x + fw, cy - fh / 2.0), 4.2, 4.2)
        # trailing side: bars | red dot (unencrypted) | ping | chevron
        draw_glyph(p, "chev_r", QPointF(end - 3, cy), alpha("faint", 200), 1.4, 0.65)
        ms = b.pings.get(link)
        if ms is None:
            txt, col, lit = "—", qc("faint"), 0
        elif ms < 0:
            txt, col, lit = tr_short(b.why.get(link)), qc("bad"), 0
        else:
            txt = "%d ms" % ms
            col = qc("ok") if ms < 300 else qc("warn") if ms < 800 else qc("bad")
            lit = 4 if ms < 150 else 3 if ms < 300 else 2 if ms < 600 else 1
        p.setFont(pill_font(8.5, True))
        fm = QFontMetrics(p.font())
        tw = fm.horizontalAdvance(txt)
        box_r = end - 14
        box_w = 62
        p.setPen(col)
        p.drawText(QRectF(box_r - box_w, rect.y(), box_w, rect.height()), right, txt)
        text_left = box_r - min(tw, box_w)
        plain = is_plain_ob(info.get("outbound"))
        if plain:                                       # red dot right before the ping number
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor("#E5484D"))
            p.drawEllipse(QPointF(text_left - 7, cy), 3.5, 3.5)
        bars_r = box_r - box_w - 4
        for i in range(4):
            bh = 4 + i * 2.6
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(col if i < lit else alpha("faint", 90))
            p.drawRoundedRect(QRectF(bars_r - 16 + i * 4.4, cy + 6 - bh, 2.8, bh), 1, 1)
        names_r = bars_r - 16 - 12
        nx = x + fw + 10
        width = max(names_r - nx, 30)
        p.setFont(pill_font(9, True))
        f1 = QFontMetrics(p.font())
        tag = tr("plain_tag")
        p.setFont(pill_font(6.5, True))
        tagw = QFontMetrics(p.font()).horizontalAdvance(tag) + 16 if plain else 0
        p.setFont(pill_font(9, True))
        shown = f1.elidedText(clean, Qt.TextElideMode.ElideRight, int(max(width - tagw - 6, 30)))
        sw = f1.horizontalAdvance(shown)
        p.setPen(qc("text"))
        p.drawText(QRectF(nx, rect.y() + 2, width, 16), left, shown)
        if plain:                                       # small amber "NO TLS" chip after the name
            warn = qc("warn")
            chip = QRectF(nx + sw + 6, rect.y() + 5.5, tagw, 10)
            fill = QColor(warn)
            fill.setAlpha(44)
            p.setPen(QPen(warn, 0.8))
            p.setBrush(fill)
            p.drawRoundedRect(chip, 5, 5)
            lx, ly = chip.x() + 6, chip.center().y() + 1
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawArc(QRectF(lx - 1.5, ly - 3.6, 3, 3.6), 0, 180 * 16)
            p.setBrush(warn)
            p.drawRoundedRect(QRectF(lx - 2.2, ly - 0.8, 4.4, 3.2), 0.8, 0.8)
            p.setPen(warn)
            p.setFont(pill_font(6.5, True))
            p.drawText(QRectF(chip.x() + 9, chip.y(), chip.width() - 9, chip.height()),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, tag)
        p.setPen(qc("muted"))
        p.setFont(pill_font(7))
        f2 = QFontMetrics(p.font())
        sub = "%s  ·  %s:%s" % (str(info.get("proto", "")).upper(), info.get("host", ""), info.get("port", ""))
        p.drawText(QRectF(nx, rect.y() + 18, width, 12), left,
                   f2.elidedText(sub, Qt.TextElideMode.ElideRight, int(width)))


class ServerView(QListView):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.setMouseTracking(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setVerticalScrollMode(QListView.ScrollMode.ScrollPerPixel)
        self.setUniformItemSizes(False)
        self.setSelectionMode(QListView.SelectionMode.NoSelection)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setStyleSheet("background:transparent;")
        self.verticalScrollBar().setSingleStep(24)

    def leaveEvent(self, _e):
        if self.win.hover_row:
            self.win.hover_row = None
            self.viewport().update()

    def mouseMoveEvent(self, e):
        idx = self.indexAt(e.position().toPoint())
        row = idx.data(Qt.ItemDataRole.UserRole) if idx.isValid() else None
        h = (row[1], row[2]) if row and row[0] == "srv" else None
        if h != self.win.hover_row:
            self.win.hover_row = h
            self.viewport().update()
        super().mouseMoveEvent(e)

    def mousePressEvent(self, e):
        pos = e.position().toPoint()
        idx = self.indexAt(pos)
        row = idx.data(Qt.ItemDataRole.UserRole) if idx.isValid() else None
        if not row or e.button() != Qt.MouseButton.LeftButton:
            return super().mousePressEvent(e)
        b, rect = self.win.b, self.visualRect(idx)
        dele = self.itemDelegate()
        g = b.find_group(row[1])
        if not g:
            return
        if row[0] == "group":
            for k, _t, r in dele.pills(rect, g):
                if r.contains(pos):
                    self.win.group_action(k, g)
                    return
            if row[1] in self.win.collapsed:
                self.win.collapsed.discard(row[1])
            else:
                self.win.collapsed.add(row[1])
            self.win.model.rebuild()
            return
        link = row[2]
        if not b.is_real(link):
            return
        if g.get("free") and dele.check_rect(rect).adjusted(-6, -6, 6, 6).contains(pos):
            b.toggle_check(row[1], link)
            return
        b.select(row[1], link)
        if b.state == "on" and b.conn != (row[1], link) and b.hot:
            b.connect()

    def mouseDoubleClickEvent(self, e):
        idx = self.indexAt(e.position().toPoint())
        row = idx.data(Qt.ItemDataRole.UserRole) if idx.isValid() else None
        if row and row[0] == "srv" and self.win.b.is_real(row[2]):
            self.win.b.select(row[1], row[2])
            if self.win.b.state == "off":
                self.win.b.connect()

    def contextMenuEvent(self, e):
        idx = self.indexAt(e.pos())
        row = idx.data(Qt.ItemDataRole.UserRole) if idx.isValid() else None
        if not row or row[0] != "srv" or not self.win.b.is_real(row[2]):
            return
        b = self.win.b
        m = QMenu(self)
        a1 = m.addAction(tr("test"))
        a2 = m.addAction(tr("copy_json"))
        a4 = m.addAction(tr("diagnose"))
        a5 = m.addAction(tr("report_srv"))
        a3 = m.addAction(tr("delete"))
        act = m.exec(e.globalPos())
        if act == a5:
            self.win.conn_report([row[2]])
        elif act == a4:
            b.diagnose_link(row[2])
        elif act == a1:
            b.ping_links([row[2]])
        elif act == a2:
            b.select(row[1], row[2])
            txt = b.copy_json_text()
            if txt:
                QApplication.clipboard().setText(txt)
                b.say("t_copied")
        elif act == a3:
            b.delete_links(row[1], [row[2]])


# ====================================================================== dialogs
class ReportDialog(QDialog):
    """A report the person can read, select, copy (button) and save as a text file."""

    def __init__(self, parent, title, summary, text):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setLayoutDirection(parent.layoutDirection() if parent is not None else Qt.LayoutDirection.LeftToRight)
        self.resize(760, 560)
        self.text = text
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 14)
        lay.setSpacing(10)
        if summary:
            sm = QLabel(summary)
            sm.setWordWrap(True)
            sm.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            sm.setFont(pill_font(10, True))
            lay.addWidget(sm)
        self.edit = QPlainTextEdit(text)
        self.edit.setReadOnly(True)
        self.edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        mono = QFont("Consolas")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        mono.setPointSizeF(9.5)
        self.edit.setFont(mono)
        self.edit.setLayoutDirection(Qt.LayoutDirection.LeftToRight)       # reports are English technical text
        lay.addWidget(self.edit, 1)
        row = QHBoxLayout()
        self.copy_btn = QPushButton(tr("rep_copy"))
        self.copy_btn.setObjectName("primary")
        self.copy_btn.clicked.connect(self.copy)
        row.addWidget(self.copy_btn)
        sv = QPushButton(tr("rep_save"))
        sv.clicked.connect(self.save)
        row.addWidget(sv)
        self.msg = QLabel("")
        self.msg.setStyleSheet("color:%s; font-weight:600;" % T["ok"])
        row.addWidget(self.msg, 1)
        cl = QPushButton(tr("rep_close"))
        cl.clicked.connect(self.accept)
        row.addWidget(cl)
        lay.addLayout(row)
        self.copy()                                        # already on the clipboard when the window opens

    def copy(self):
        QApplication.clipboard().setText(self.text)
        self.msg.setText(tr("rep_copied"))

    def save(self):
        import datetime
        import os
        name = "zdgate-report-%s.txt" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        start = os.path.join(os.path.expanduser("~"), "Desktop")
        path, _ = QFileDialog.getSaveFileName(self, tr("rep_save"), os.path.join(start if os.path.isdir(start) else "", name),
                                              "Text (*.txt)")
        if path:
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(self.text)
                self.msg.setText(tr("rep_saved"))
            except OSError as e:
                self.msg.setText(str(e))


class LiveReportDialog(ReportDialog):
    """A report that grows line by line while the checks run; closing the window stops the checks."""
    _init = True

    def __init__(self, parent, title, summary, cancel):
        super().__init__(parent, title, summary, "")
        self._init = False
        self.cancel = cancel                               # closing the window does NOT stop the checks: they go on

    def copy(self):
        if self._init:                                     # do not wipe the clipboard with an empty report
            return
        super().copy()

    def add(self, line):
        self.text += line + "\n"
        self.edit.appendPlainText(line)
        sb = self.edit.verticalScrollBar()
        sb.setValue(sb.maximum())

    def finish(self):
        self.copy()
        self.msg.setText(tr("rep_conn_done"))


class ImportDialog(QDialog):
    def __init__(self, win, title, hint, qr=False):
        super().__init__(win)
        self.setLayoutDirection(QApplication.instance().layoutDirection())
        self.win = win
        self.setWindowTitle(title)
        self.setMinimumWidth(400)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(10)
        h = QLabel(title)
        h.setFont(pill_font(12, True))
        lay.addWidget(h)
        lay.addWidget(QLabel(hint))
        self.edit = QPlainTextEdit()
        self.edit.setMinimumHeight(140)
        lay.addWidget(self.edit)
        row = QHBoxLayout()
        pb = QPushButton(tr("paste"))
        pb.clicked.connect(lambda: self.edit.setPlainText(QApplication.clipboard().text()))
        row.addWidget(pb)
        if qr:
            qb = QPushButton(tr("qr"))
            qb.clicked.connect(self.read_qr)
            row.addWidget(qb)
        row.addStretch(1)
        cb = QPushButton(tr("cancel"))
        cb.clicked.connect(self.reject)
        ok = QPushButton(tr("import"))
        ok.setObjectName("primary")
        ok.clicked.connect(self.accept)
        row.addWidget(cb)
        row.addWidget(ok)
        lay.addLayout(row)

    def read_qr(self):
        path, _ = QFileDialog.getOpenFileName(self, tr("qr"), "", "Images (*.png *.jpg *.jpeg *.bmp *.webp)")
        if not path:
            return
        try:
            from PIL import Image
            from pyzbar.pyzbar import decode
            codes = decode(Image.open(path))
            txt = "\n".join(c.data.decode("utf-8", "replace") for c in codes)
        except Exception:                                                # noqa: BLE001
            txt = ""
        if txt:
            self.edit.appendPlainText(txt)
        else:
            self.win.b.say("t_no_links")


class EditDialog(QDialog):
    def __init__(self, win, g):
        super().__init__(win)
        self.setLayoutDirection(QApplication.instance().layoutDirection())
        self.setWindowTitle(tr("edit_title"))
        self.setMinimumWidth(380)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(8)
        h = QLabel(tr("edit_title"))
        h.setFont(pill_font(12, True))
        lay.addWidget(h)
        lay.addWidget(QLabel(tr("name")))
        self.name = QLineEdit(g["name"])
        lay.addWidget(self.name)
        lay.addWidget(QLabel(tr("url")))
        self.url = QLineEdit(g.get("url", ""))
        self.url.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        lay.addWidget(self.url)
        lay.addWidget(QLabel(tr("interval")))
        self.iv = QComboBox()
        cur = int(g.get("interval", 60) or 0)
        opts = list(SUB_INTERVALS)
        if cur not in opts:
            opts.append(cur)
        for s in opts:
            self.iv.addItem(interval_label(s), s)
        self.iv.setCurrentIndex(opts.index(cur))
        lay.addWidget(self.iv)
        row = QHBoxLayout()
        row.addStretch(1)
        cb = QPushButton(tr("cancel"))
        cb.clicked.connect(self.reject)
        ok = QPushButton(tr("save"))
        ok.setObjectName("primary")
        ok.clicked.connect(self.accept)
        row.addWidget(cb)
        row.addWidget(ok)
        lay.addSpacing(6)
        lay.addLayout(row)


# ====================================================================== main window
class StatsCanvas(QWidget):
    """Usage numbers, a 7-day chart and the best servers of the moment."""

    def __init__(self, win):
        super().__init__()
        self.win = win
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update)
        self.timer.start(1000)

    def card(self, p, r, title, value, color=None):
        p.setPen(QPen(alpha("border", 200), 1))
        p.setBrush(qc("panel"))
        p.drawRoundedRect(r, 14, 14)
        rtl = self.isRightToLeft()
        lead = Qt.AlignmentFlag.AlignRight if rtl else Qt.AlignmentFlag.AlignLeft
        p.setPen(qc("muted"))
        p.setFont(pill_font(8.5))
        p.drawText(r.adjusted(14, 10, -14, 0), lead | Qt.AlignmentFlag.AlignTop, title)
        p.setPen(color or qc("text"))
        p.setFont(pill_font(14, True))
        p.drawText(r.adjusted(14, 0, -14, -10), lead | Qt.AlignmentFlag.AlignBottom, value)

    def paintEvent(self, _e):
        b = self.win.b
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        W = self.width()
        gap = 10
        days = b.usage_days(7)
        today = days[-1]
        cw = (W - 2 * gap) / 3.0
        top = 4
        for i, (title, val, col) in enumerate((
                (tr("download"), fmt_bytes(today[1]), qc("accent")),
                (tr("upload"), fmt_bytes(today[2]), qc("ok")),
                (tr("connected_time"), "%d:%02d" % (today[3] // 3600, today[3] // 60 % 60), None))):
            self.card(p, QRectF(i * (cw + gap), top, cw, 70), title, val, col)
        top += 80
        hw = (W - gap) / 2.0
        self.card(p, QRectF(0, top, hw, 62), tr("switches_today"), str(today[4]))
        tot = sum(d[1] + d[2] for d in days)
        self.card(p, QRectF(hw + gap, top, hw, 62), tr("last7"), fmt_bytes(tot))
        top += 72
        # bar chart
        ch = QRectF(0, top, W, 190)
        p.setPen(QPen(alpha("border", 200), 1))
        p.setBrush(qc("panel"))
        p.drawRoundedRect(ch, 14, 14)
        mx = max([max(d[1], d[2]) for d in days] + [1])
        area = ch.adjusted(16, 30, -16, -26)
        slot = area.width() / 7.0
        for i, d in enumerate(days):
            x = area.x() + i * slot
            for j, (val, col) in enumerate(((d[1], qc("accent")), (d[2], qc("ok")))):
                h = max(2.0, area.height() * val / mx) if val else 2.0
                bar = QRectF(x + slot * (0.16 + 0.34 * j), area.bottom() - h, slot * 0.28, h)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(col if val else alpha("faint", 90))
                p.drawRoundedRect(bar, 3, 3)
            p.setPen(qc("text") if i == 6 else qc("faint"))
            p.setFont(pill_font(8, i == 6))
            p.drawText(QRectF(x, area.bottom() + 4, slot, 16), Qt.AlignmentFlag.AlignCenter, d[0][8:])
        p.setPen(qc("muted"))
        p.setFont(pill_font(8.5, True))
        p.drawText(ch.adjusted(16, 8, -16, 0), (Qt.AlignmentFlag.AlignRight if self.isRightToLeft()
                                                else Qt.AlignmentFlag.AlignLeft) | Qt.AlignmentFlag.AlignTop,
                   tr("last7"))
        p.setPen(qc("faint"))
        p.setFont(pill_font(8))
        p.drawText(ch.adjusted(16, 8, -16, 0), (Qt.AlignmentFlag.AlignLeft if self.isRightToLeft()
                                                else Qt.AlignmentFlag.AlignRight) | Qt.AlignmentFlag.AlignTop,
                   "max " + fmt_bytes(mx))
        top += 200
        # best servers
        rows = []
        for g in b.cfg["groups"]:
            for l in g["links"]:
                sc = b.score(l)
                if sc is not None and b.is_real(l) and b.pings.get(l, -1) >= 0:
                    rows.append((sc, l))
        rows.sort()
        rows = rows[:5]
        box = QRectF(0, top, W, max(self.height() - top - 4, 60))
        p.setPen(QPen(alpha("border", 200), 1))
        p.setBrush(qc("panel"))
        p.drawRoundedRect(box, 14, 14)
        p.setPen(qc("muted"))
        p.setFont(pill_font(8.5, True))
        lead = Qt.AlignmentFlag.AlignRight if self.isRightToLeft() else Qt.AlignmentFlag.AlignLeft
        p.drawText(box.adjusted(16, 8, -16, 0), lead | Qt.AlignmentFlag.AlignTop, tr("best_servers"))
        if not rows:
            p.setPen(qc("faint"))
            p.drawText(box, Qt.AlignmentFlag.AlignCenter, tr("no_data"))
        for i, (_sc, l) in enumerate(rows):
            y = box.y() + 30 + i * 30
            if y + 26 > box.bottom():
                break
            info = b.get_info(l)
            code, clean = parse_country(info["name"])
            draw_flag(p, QRectF(box.x() + 16, y + 3, 24, 16), code)
            p.setPen(qc("text"))
            p.setFont(pill_font(9.5))
            fm = QFontMetrics(p.font())
            p.drawText(QRectF(box.x() + 48, y, box.width() - 190, 22), Qt.AlignmentFlag.AlignVCenter,
                       fm.elidedText(clean, Qt.TextElideMode.ElideRight, int(box.width() - 190)))
            sp = b.speed.get(l)
            txt = "%d ms" % b.pings[l] + (("  ·  %s/s" % fmt_bytes(sp[0] * 1024)) if sp else "")
            p.setPen(qc("ok"))
            p.setFont(pill_font(9, True))
            p.drawText(QRectF(box.right() - 160, y, 144, 22), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, txt)
        p.end()


class StepArt(QWidget):
    def __init__(self, idx):
        super().__init__()
        self.idx = idx
        self.setFixedSize(150, 130)

    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        c = QPointF(self.width() / 2, self.height() / 2)
        g = QRadialGradient(c, 62)
        g.setColorAt(0.5, alpha("accent", 70))
        g.setColorAt(1.0, alpha("accent", 0))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(g)
        p.drawEllipse(c, 62, 62)
        p.setPen(QPen(alpha("border", 220), 1))
        p.setBrush(qc("panel"))
        p.drawEllipse(c, 40, 40)
        pen = QPen(qc("accent"), 3)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        if self.idx == 0:
            p.drawLine(QPointF(c.x() - 14, c.y()), QPointF(c.x() + 14, c.y()))
            p.drawLine(QPointF(c.x(), c.y() - 14), QPointF(c.x(), c.y() + 14))
        elif self.idx == 1:
            for i in range(3):
                y = c.y() - 14 + i * 14
                p.drawLine(QPointF(c.x() - 4, y), QPointF(c.x() + 18, y))
                p.drawEllipse(QPointF(c.x() - 15, y), 2.5, 2.5)
        else:
            p.drawArc(QRectF(c.x() - 15, c.y() - 15, 30, 30), 125 * 16, 290 * 16)
            p.drawLine(QPointF(c.x(), c.y() - 17), QPointF(c.x(), c.y() - 3))
        p.end()


class OnboardingDialog(QDialog):
    """Three short steps for a first start (can be reopened from Settings)."""

    def __init__(self, win):
        super().__init__(win)
        self.setLayoutDirection(QApplication.instance().layoutDirection())
        self.win = win
        self.setWindowTitle(APP_TITLE)
        self.setMinimumWidth(380)
        self.step = 0
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 20, 24, 18)
        lay.setSpacing(10)
        self.stack = QStackedWidget()
        for i in range(3):
            page = QWidget()
            pl = QVBoxLayout(page)
            pl.setSpacing(8)
            art = StepArt(i)
            pl.addWidget(art, 0, Qt.AlignmentFlag.AlignHCenter)
            t = QLabel(tr("ob_t%d" % (i + 1)))
            t.setFont(pill_font(14, True))
            t.setAlignment(Qt.AlignmentFlag.AlignCenter)
            d = QLabel(tr("ob_d%d" % (i + 1)))
            d.setWordWrap(True)
            d.setAlignment(Qt.AlignmentFlag.AlignCenter)
            d.setStyleSheet("color:%s;" % T["muted"])
            pl.addWidget(t)
            pl.addWidget(d)
            if i == 0:
                ab = QPushButton(tr("add_title"))
                ab.setObjectName("primary")
                ab.clicked.connect(self.add_now)
                pl.addWidget(ab, 0, Qt.AlignmentFlag.AlignHCenter)
            self.stack.addWidget(page)
        lay.addWidget(self.stack)
        self.dots = QLabel("")
        self.dots.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.dots)
        row = QHBoxLayout()
        self.skip = QPushButton(tr("skip"))
        self.skip.clicked.connect(self.finish)
        self.back = QPushButton(tr("back"))
        self.back.clicked.connect(lambda: self.go(-1))
        self.next = QPushButton(tr("next"))
        self.next.setObjectName("primary")
        self.next.clicked.connect(lambda: self.go(1))
        row.addWidget(self.skip)
        row.addStretch(1)
        row.addWidget(self.back)
        row.addWidget(self.next)
        lay.addLayout(row)
        self.refresh()

    def add_now(self):
        self.win.add_dialog()
        self.go(1)

    def go(self, d):
        if self.step + d >= 3:
            return self.finish()
        self.step = max(0, self.step + d)
        self.refresh()

    def refresh(self):
        self.stack.setCurrentIndex(self.step)
        self.dots.setText("  ".join("●" if i == self.step else "○" for i in range(3)))
        self.dots.setStyleSheet("color:%s; font-size:11pt;" % T["accent"])
        self.back.setVisible(self.step > 0)
        self.next.setText(tr("done") if self.step == 2 else tr("next"))

    def finish(self):
        self.win.b.set_cfg("onboarded", True)
        self.accept()


class Bridge(QObject):
    sig = Signal(str)
    sig_text = Signal(str)
    sig_probe = Signal(str)
    sig_driver = Signal(str)
    sig_copy = Signal(str)
    sig_live = Signal(str)
    sig_live_done = Signal(str)


class MainWindow(QWidget):
    def __init__(self, backend, app_icon):
        super().__init__()
        self.b = backend
        self.app_icon = app_icon
        self.collapsed = set()
        self.hover_row = None
        self.dirty = set()
        self.quitting = False
        self.clip_text = ""
        self.query, self.flt = "", "all"
        self.clip_seen = set()
        self.toast_until = 0.0
        self.setWindowTitle(APP_TITLE)
        self.setWindowIcon(app_icon)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.WindowMinimizeButtonHint
                            | Qt.WindowType.WindowSystemMenuHint | Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.maxed = False
        self.resize(1060, 800)
        self.setMinimumSize(900, 620)
        self.model = ServerModel(self)
        self.bridge = Bridge()
        self.bridge.sig.connect(self.on_notify)
        self.bridge.sig_text.connect(self.tun_report)
        self.bridge.sig_probe.connect(self.probe_report)
        self.bridge.sig_driver.connect(self.driver_report)
        self.bridge.sig_copy.connect(self.copy_report)
        self.bridge.sig_live.connect(self.live_add)
        self.bridge.sig_live_done.connect(self.live_done)
        self._live, self._rep_cancel, self._rep_running = None, None, False
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.flush)
        self.timer.start(150)
        self.tray = None
        self.build()
        self.setup_tray()
        self.setup_shortcuts()
        self.maybe_onboard()
        QApplication.clipboard().dataChanged.connect(self.check_clipboard)

    def paintEvent(self, _e):
        if self.maxed:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(SHADOW):
            c = QColor(0, 0, 0, max(1, int(46 * (i / SHADOW) ** 2.2)))
            p.setBrush(c)
            r = QRectF(self.rect()).adjusted(i, i + 3, -i, -i + 1)
            p.drawRoundedRect(r, 18 + (SHADOW - i) * 0.6, 18 + (SHADOW - i) * 0.6)
        p.end()

    def pdir(self):
        return Qt.LayoutDirection.RightToLeft if i18n.is_rtl() else Qt.LayoutDirection.LeftToRight

    # ---- (re)build all widgets; used at start and after a language / theme change
    def build(self):
        global T
        T = dict(THEMES[self.b.cfg["theme"]])
        T.update(TWEAK[self.b.cfg["theme"]])
        i18n.set_lang(self.b.cfg["lang"])
        QApplication.instance().setLayoutDirection(self.pdir())
        QApplication.instance().setStyleSheet(make_qss())
        self.setLayoutDirection(Qt.LayoutDirection.LeftToRight)      # frame / sidebar / home keep one layout
        old = self.layout()
        if old is not None:
            QWidget().setLayout(old)             # detach the old layout (and its widgets) from self
        m = 0 if self.maxed else SHADOW
        outer = QVBoxLayout(self)
        outer.setContentsMargins(m, m, m, m)
        root = RootFrame()
        root.setObjectName("root")
        outer.addWidget(root)
        lay = QVBoxLayout(root)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        self.titlebar = TitleBar(self)
        lay.addWidget(self.titlebar)
        body = QHBoxLayout()
        body.setSpacing(0)
        self.stack = QStackedWidget()
        self.sidebar = Sidebar(self)
        body.addWidget(self.sidebar)
        right = QVBoxLayout()
        right.setSpacing(0)
        right.addWidget(self.stack, 1)
        foot = QHBoxLayout()
        foot.setContentsMargins(18, 0, 6, 6)
        self.toast = QLabel("")
        self.toast.setObjectName("toast")
        self.toast.setFixedHeight(22)
        foot.addWidget(self.toast, 1)
        foot.addWidget(QSizeGrip(self))
        right.addLayout(foot)
        body.addLayout(right, 1)
        lay.addLayout(body, 1)
        self.stack.addWidget(self.build_home())          # 0
        self.stack.addWidget(self.build_settings())      # 1
        self.stack.addWidget(self.build_stats())         # 2
        self.stack.addWidget(self.build_file())          # 3
        self.stack.addWidget(self.build_about())         # 4
        self.stack.addWidget(self.build_share())         # 5
        self.stack.currentChanged.connect(lambda _i: self.sidebar.refresh())
        self.model.rebuild()
        self.refresh_events()

    def goto(self, i):
        self.stack.setCurrentIndex(i)
        if i == 5 and not self.b.share.adapters and not self.b.share.scanning:
            self.b.share.scan()

    def build_home(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(18, 14, 18, 8)
        lay.setSpacing(12)
        # clipboard banner
        self.banner = QFrame()
        self.banner.setObjectName("banner")
        bl = QHBoxLayout(self.banner)
        bl.setContentsMargins(12, 6, 8, 6)
        self.banner_lbl = QLabel("")
        bl.addWidget(self.banner_lbl, 1)
        bi = QPushButton(tr("import_clip"))
        bi.setObjectName("primary")
        bi.clicked.connect(self.banner_import)
        bd = QPushButton(tr("dismiss"))
        bd.clicked.connect(self.banner.hide)
        bl.addWidget(bi)
        bl.addWidget(bd)
        self.banner.hide()
        lay.addWidget(self.banner)
        top = QHBoxLayout()
        top.setSpacing(12)
        self.hero = Hero(self)
        self.info = InfoCard(self)
        top.addWidget(self.hero, 4)
        top.addWidget(self.info, 5)
        lay.addLayout(top)
        # server list card
        card = QFrame()
        card.setObjectName("card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(0, 0, 0, 4)
        cl.setSpacing(0)
        headw = QWidget()
        hl = QHBoxLayout(headw)
        hl.setContentsMargins(16, 10, 10, 8)
        hl.setSpacing(6)
        t = QLabel(tr("server_list"))
        t.setFont(pill_font(11.5, True))
        hl.addWidget(t)
        hl.addStretch(1)
        self.search = QLineEdit()
        self.search.setPlaceholderText(tr("search_ph"))
        self.search.setClearButtonEnabled(True)
        self.search.setText(self.query)
        self.search.setMaximumWidth(230)
        self.search.setStyleSheet("padding:3px 8px;")
        self.search.textChanged.connect(self.on_query)
        hl.addWidget(self.search, 1)
        self.fbox = QComboBox()
        self.fbox.setMinimumWidth(100)
        self.fbox.setStyleSheet("padding:3px 8px;")
        self.fbox.activated.connect(lambda i: self.on_filter(self.fbox.itemData(i)))
        hl.addWidget(self.fbox)
        for kind, tip, fn in (("bolt", tr("tip_test"), self.test_all), ("plus", tr("tip_add"), self.add_dialog),
                              ("star", tr("tip_free"), self.free_dialog),
                              ("refresh", tr("tip_refresh"), self.b.update_all)):
            ib = IconButton(kind, size=(30, 28), tip=tip)
            ib.clicked.connect(lambda *_a, f=fn: f())
            hl.addWidget(ib)
        cl.addWidget(headw)
        sep = QFrame()
        sep.setFixedHeight(1)
        sep.setStyleSheet("background:%s;" % T["border"])
        cl.addWidget(sep)
        self.fill_filters()
        self.view = ServerView(self)
        self.view.setModel(self.model)
        self.view.setItemDelegate(ServerDelegate(self))
        cl.addWidget(self.view, 1)
        lay.addWidget(card, 1)
        # import bar
        bar = QFrame()
        bar.setObjectName("card")
        bar.setFixedHeight(64)
        bh = QHBoxLayout(bar)
        bh.setContentsMargins(14, 8, 14, 8)
        bh.setSpacing(12)
        bh.addWidget(GlyphBox("folder", 38))
        bx = QVBoxLayout()
        bx.setSpacing(1)
        it = QLabel(tr("import_title"))
        it.setFont(pill_font(10, True))
        isb = QLabel(tr("import_sub"))
        isb.setStyleSheet("color:%s; font-size:8pt;" % T["muted"])
        bx.addWidget(it)
        bx.addWidget(isb)
        bh.addLayout(bx, 1)
        pb = QPushButton(tr("paste"))
        pb.clicked.connect(self.paste_clip)
        bh.addWidget(pb)
        bb = QPushButton(tr("browse"))
        bb.setObjectName("primary")
        bb.clicked.connect(self.browse_file)
        bh.addWidget(bb)
        lay.addWidget(bar)
        return page

    def build_file(self):
        page = QWidget()
        page.setLayoutDirection(self.pdir())
        outer = QVBoxLayout(page)
        outer.setContentsMargins(22, 16, 22, 16)
        outer.setSpacing(10)
        t = QLabel(tr("open_file_title"))
        t.setFont(pill_font(14, True))
        s = QLabel(tr("open_file_sub"))
        s.setStyleSheet("color:%s;" % T["muted"])
        s.setWordWrap(True)
        outer.addWidget(t)
        outer.addWidget(s)
        outer.addSpacing(6)
        for kind, k, fn in (("folder", "act_browse", self.browse_file), ("paste", "act_paste", self.paste_clip),
                            ("link", "act_link", self.add_dialog), ("qr", "act_qr", self.qr_import),
                            ("star", "act_free", self.free_dialog)):
            row = QHBoxLayout()
            row.addStretch(1)
            ac = ActionCard(kind, tr(k), tr(k + "_sub"), fn)
            ac.setMaximumWidth(700)
            row.addWidget(ac, 100)
            row.addStretch(1)
            outer.addLayout(row)
        outer.addStretch(1)
        return page

    def build_about(self):
        page = QWidget()
        page.setLayoutDirection(self.pdir())
        outer = QVBoxLayout(page)
        outer.setContentsMargins(22, 16, 22, 16)
        outer.setSpacing(12)
        ab = QLabel(tr("about"))
        ab.setFont(pill_font(14, True))
        outer.addWidget(ab)
        card = QFrame()
        card.setObjectName("card")
        card.setMaximumWidth(540)
        cl = QVBoxLayout(card)
        cl.setContentsMargins(20, 18, 20, 18)
        cl.setSpacing(12)
        top = QHBoxLayout()
        top.setSpacing(14)
        logo = QLabel()
        if not self.app_icon.isNull():
            logo.setPixmap(self.app_icon.pixmap(56, 56))
        top.addWidget(logo)
        box = QVBoxLayout()
        nm = QLabel(APP_TITLE)
        nm.setFont(pill_font(16, True))
        vl = QLabel(tr("version_line", v=APP_VERSION))
        vl.setStyleSheet("color:%s;" % T["accent_text"])
        ds = QLabel(tr("about_text"))
        ds.setWordWrap(True)
        ds.setStyleSheet("color:%s; font-size:9pt;" % T["muted"])
        box.addWidget(nm)
        box.addWidget(vl)
        box.addWidget(ds)
        top.addLayout(box, 1)
        cl.addLayout(top)
        cl.addWidget(HairLine(90))
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(8)
        for i, (k, v) in enumerate(((tr("version"), APP_VERSION), (tr("developer"), DEVELOPER),
                                    (tr("updated"), BUILD_DATE))):
            kl = QLabel(k)
            kl.setStyleSheet("color:%s;" % T["faint"])
            vv = QLabel(v)
            vv.setFont(pill_font(10, True))
            vv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            grid.addWidget(kl, i, 0)
            grid.addWidget(vv, i, 1)
        grid.setColumnStretch(1, 1)
        cl.addLayout(grid)
        mb = QLabel(tr("made_by"))
        mb.setStyleSheet("color:%s; font-size:9pt;" % T["faint"])
        cl.addWidget(mb)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(card, 100)
        row.addStretch(1)
        outer.addLayout(row)
        outer.addStretch(1)
        return page

    def build_share(self):
        self.b.share.ensure_credentials()          # a name and a password are ready before the first start
        sc = FitScroll()
        sc.setWidgetResizable(True)
        page = QWidget()
        sc.setWidget(page)
        page.setAutoFillBackground(False)
        sc.viewport().setAutoFillBackground(False)
        page.setLayoutDirection(self.pdir())
        outer = QVBoxLayout(page)
        outer.setContentsMargins(22, 16, 22, 16)
        outer.setSpacing(12)
        t = QLabel(tr("sh_title"))
        t.setFont(pill_font(14, True))
        outer.addWidget(t)
        sub = QLabel(tr("sh_sub"))
        sub.setWordWrap(True)
        sub.setStyleSheet("color:%s;" % T["muted"])
        outer.addWidget(sub)
        card = QFrame()
        card.setObjectName("card")
        card.setMaximumWidth(700)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(8)
        crow = QHBoxLayout()
        crow.addStretch(1)
        crow.addWidget(card, 100)
        crow.addStretch(1)
        outer.addLayout(crow)
        # switch + status
        top = QHBoxLayout()
        top.setSpacing(10)
        self.sh_sw = ToggleSwitch(bool(self.b.cfg.get("share_on")))
        self.sh_sw.toggled.connect(self.share_toggle)
        top.addWidget(self.sh_sw)
        sl = QLabel(tr("sh_switch"))
        sl.setFont(pill_font(10.5, True))
        top.addWidget(sl)
        self.sh_status = QLabel("")
        self.sh_status.setWordWrap(True)
        top.addWidget(self.sh_status, 1)
        lay.addLayout(top)
        self.sh_proxy = QLabel("")
        self.sh_proxy.setWordWrap(True)
        self.sh_proxy.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.sh_proxy.setStyleSheet("color:%s; font-size:9pt;" % T["muted"])
        self.sh_proxy.hide()
        self.sh_traffic = QLabel("")
        self.sh_traffic.setWordWrap(True)
        self.sh_traffic.hide()
        self.sh_flow = QLabel("")
        self.sh_flow.setFont(pill_font(10, True))
        self.sh_flow.setStyleSheet("color:%s;" % T["accent_text"])
        lay.addWidget(self.sh_flow)
        lay.addWidget(self.sh_proxy)
        lay.addWidget(self.sh_traffic)
        how = QLabel(tr("sh_how"))
        how.setWordWrap(True)
        how.setStyleSheet("color:%s; font-size:9pt;" % T["faint"])
        lay.addWidget(how)
        lay.addWidget(HairLine(90))
        # input
        lay.addWidget(QLabel(tr("sh_in_title")))
        self.sh_in = QComboBox()
        self.sh_in.activated.connect(lambda i: self.share_pick("in", self.sh_in.itemData(i)))
        lay.addWidget(self.sh_in)
        self.sh_in_info = QLabel("")
        self.sh_in_info.setWordWrap(True)
        self.sh_in_info.setStyleSheet("color:%s; font-size:9pt;" % T["faint"])
        lay.addWidget(self.sh_in_info)
        # same-adapter mode: a separate option
        lay.addWidget(HairLine(90))
        self.sh_same = QCheckBox(tr("sh_same"))
        self.sh_same.setFont(pill_font(10, True))
        self.sh_same.setChecked(bool(self.b.cfg.get("share_same")))
        self.sh_same.toggled.connect(self.share_same)
        lay.addWidget(self.sh_same)
        sh_ = QLabel(tr("sh_same_hint"))
        sh_.setWordWrap(True)
        sh_.setStyleSheet("color:%s; font-size:9pt;" % T["faint"])
        lay.addWidget(sh_)
        lay.addWidget(HairLine(90))
        # output
        lay.addWidget(QLabel(tr("sh_out_title")))
        self.sh_out = QComboBox()
        self.sh_out.activated.connect(lambda i: self.share_pick("out", self.sh_out.itemData(i)))
        lay.addWidget(self.sh_out)
        self.sh_out_info = QLabel("")
        self.sh_out_info.setWordWrap(True)
        self.sh_out_info.setStyleSheet("color:%s; font-size:9pt;" % T["faint"])
        lay.addWidget(self.sh_out_info)
        srow = QHBoxLayout()
        self.sh_scan_btn = QPushButton(tr("sh_scan"))
        self.sh_scan_btn.clicked.connect(lambda: self.b.share.scan())
        srow.addWidget(self.sh_scan_btn)
        self.sh_scan_lbl = QLabel("")
        self.sh_scan_lbl.setStyleSheet("color:%s; font-size:9pt;" % T["faint"])
        srow.addWidget(self.sh_scan_lbl, 1)
        self.sh_probe_btn = QPushButton(tr("sh_probe"))
        self.sh_probe_btn.clicked.connect(self.share_probe)
        srow.addWidget(self.sh_probe_btn)
        self.sh_log_btn = QPushButton(tr("rep_log"))
        self.sh_log_btn.clicked.connect(self.copy_log)
        srow.addWidget(self.sh_log_btn)
        self.sh_rep_btn = QPushButton(tr("sh_report"))
        self.sh_rep_btn.clicked.connect(self.share_report)
        srow.addWidget(self.sh_rep_btn)
        lay.addLayout(srow)
        self.sh_all = QCheckBox(tr("sh_all"))
        self.sh_all.setChecked(bool(self.b.cfg.get("share_all")))
        self.sh_all.toggled.connect(self.share_all)
        lay.addWidget(self.sh_all)
        self.sh_dns = QCheckBox(tr("sh_dns"))
        self.sh_dns.setChecked(bool(self.b.cfg.get("share_dns", False)))
        self.sh_dns.toggled.connect(lambda v: self.b.set_cfg("share_dns", bool(v)))
        lay.addWidget(self.sh_dns)
        self.sh_dns_reset = QPushButton(tr("sh_dns_reset"))
        self.sh_dns_reset.clicked.connect(self.share_dns_reset)
        lay.addWidget(self.sh_dns_reset)
        dh = QLabel(tr("sh_dns_hint"))
        dh.setWordWrap(True)
        dh.setStyleSheet("color:%s; font-size:9pt;" % T["faint"])
        lay.addWidget(dh)
        lay.addWidget(HairLine(90))
        # hotspot settings (Wi-Fi output)
        self.sh_hot = QWidget()
        hl = QVBoxLayout(self.sh_hot)
        hl.setContentsMargins(0, 0, 0, 0)
        hl.setSpacing(8)
        ht = QLabel(tr("sh_net"))
        ht.setFont(pill_font(10.5, True))
        hl.addWidget(ht)
        hl.addWidget(QLabel(tr("sh_ssid")))
        self.sh_ssid = QLineEdit(self.b.cfg.get("share_ssid", ""))
        self.sh_ssid.setMaxLength(32)
        self.sh_ssid.returnPressed.connect(lambda: self.share_creds(True))
        hl.addWidget(self.sh_ssid)
        hl.addWidget(QLabel(tr("sh_pass")))
        prow = QHBoxLayout()
        self.sh_pass = QLineEdit(self.b.cfg.get("share_pass", ""))
        self.sh_pass.setMaxLength(63)
        self.sh_pass.returnPressed.connect(lambda: self.share_creds(True))
        prow.addWidget(self.sh_pass, 1)
        gen = QPushButton(tr("sh_gen"))
        gen.clicked.connect(self.share_newpass)
        prow.addWidget(gen)
        hl.addLayout(prow)
        show = QCheckBox(tr("sh_show"))
        show.setChecked(True)
        show.toggled.connect(lambda v: self.sh_pass.setEchoMode(
            QLineEdit.EchoMode.Normal if v else QLineEdit.EchoMode.Password))
        hl.addWidget(show)
        srow2 = QHBoxLayout()
        sv = QPushButton(tr("sh_save"))
        sv.setObjectName("primary")
        sv.clicked.connect(lambda: self.share_creds(True))
        srow2.addWidget(sv)
        self.sh_msg = QLabel("")
        self.sh_msg.setWordWrap(True)
        srow2.addWidget(self.sh_msg, 1)
        hl.addLayout(srow2)
        hl.addWidget(QLabel(tr("sh_band")))
        self.sh_band = QComboBox()
        for k, tk in (("auto", "sh_band_auto"), ("low", "sh_band_low"), ("high", "sh_band_high")):
            self.sh_band.addItem(tr(tk), k)
        self.sh_band.setCurrentIndex(max(0, self.sh_band.findData(self.b.cfg.get("share_band", "auto"))))
        self.sh_band.activated.connect(self.share_band)
        hl.addWidget(self.sh_band)
        hl.addWidget(QLabel(tr("sh_engine")))
        self.sh_engine = QComboBox()
        self.sh_engine.addItem(tr("sh_engine_auto"), "auto")
        self.sh_engine.addItem(tr("sh_engine_win"), "windows")
        self.sh_engine.addItem(tr("sh_engine_own"), "own")
        self.sh_engine.setCurrentIndex(max(0, self.sh_engine.findData(self.b.cfg.get("share_engine", "auto"))))
        self.sh_engine.activated.connect(self.share_engine)
        hl.addWidget(self.sh_engine)
        self.sh_drv_btn = QPushButton(tr("sh_driver_check"))
        self.sh_drv_btn.clicked.connect(self.share_driver)
        hl.addWidget(self.sh_drv_btn)
        eh = QLabel(tr("sh_engine_hint"))
        eh.setWordWrap(True)
        eh.setStyleSheet("color:%s; font-size:9pt;" % T["faint"])
        hl.addWidget(eh)
        hl.addWidget(QLabel(tr("sh_src")))
        self.sh_src = QComboBox()
        self.sh_src.addItem(tr("sh_src_tun"), "tunnel")
        self.sh_src.addItem(tr("sh_src_in"), "input")
        self.sh_src.setCurrentIndex(max(0, self.sh_src.findData(self.b.cfg.get("share_src", "tunnel"))))
        self.sh_src.setEnabled(self.b.cfg.get("share_engine", "auto") in ("windows", "auto"))
        self.sh_src.activated.connect(self.share_src)
        hl.addWidget(self.sh_src)
        sh2 = QLabel(tr("sh_src_hint"))
        sh2.setWordWrap(True)
        sh2.setStyleSheet("color:%s; font-size:9pt;" % T["faint"])
        hl.addWidget(sh2)
        nt = QLabel(tr("sh_note_wifi"))
        nt.setWordWrap(True)
        nt.setStyleSheet("color:%s; font-size:9pt;" % T["faint"])
        hl.addWidget(nt)
        lay.addWidget(self.sh_hot)
        outer.addStretch(1)
        self.fill_share()
        return sc

    def fill_share(self):
        """Fill the adapter lists from the last scan and show the current choice."""
        from sharing import inputs, outputs, find
        sh, cfg = self.b.share, self.b.cfg
        ads = sh.adapters
        cin, cout = cfg.get("share_in", ""), cfg.get("share_out", "")
        al = bool(cfg.get("share_all"))
        same = bool(cfg.get("share_same"))
        in_items = [a for a in inputs(ads, al) if a["kind"] == "wifi"] if same else inputs(ads, al)
        for combo, items, cur, none_key in ((self.sh_in, in_items, cin, "sh_none_in"),
                                            (self.sh_out, outputs(ads, cin, al), cout, "sh_none_out")):
            combo.blockSignals(True)
            combo.clear()
            names = [a["name"] for a in items]
            if cur and cur not in names:                       # keep a saved choice visible even if it is gone
                combo.addItem(cur, cur)
            for a in items:
                combo.addItem(adapter_label(a), a["name"])
            if combo.count() == 0:
                combo.addItem(tr(none_key), "")
            combo.setCurrentIndex(max(0, combo.findData(cur)))
            combo.blockSignals(False)
        if self.sh_same.isChecked() != same:
            self.sh_same.blockSignals(True)
            self.sh_same.setChecked(same)
            self.sh_same.blockSignals(False)
        ai = find(ads, cin)
        ao = ai if same else find(ads, cout)
        if same:                                              # the output is the input: nothing to choose
            self.sh_out.blockSignals(True)
            self.sh_out.clear()
            self.sh_out.addItem(tr("sh_same_out"), cin)
            self.sh_out.blockSignals(False)
        self.sh_out.setEnabled(not same)
        self.sh_band.setEnabled(not same)
        self.sh_in_info.setText(ai["desc"] if ai else "")
        self.sh_out_info.setText(ao["desc"] if (ao and not same) else (tr("sh_same_hint_short") if same else tr("sh_out_hint")))
        self.sh_in_info.setVisible(bool(ai))
        self.sh_hot.setVisible(not ao or ao["kind"] == "wifi")
        self.sh_scan_btn.setEnabled(not sh.scanning)
        self.sh_scan_lbl.setText(tr("sh_scanning") if sh.scanning else
                                 (tr("sh_found", n=len(ads)) if ads else (tr("sh_scan_fail") if sh.scanned else "")))
        self.refresh_share()

    def refresh_share(self):
        sh, cfg = self.b.share, self.b.cfg
        key, kw, lvl = sh.status()
        col = {"ok": T["ok"], "warn": T["warn"], "bad": T["bad"]}.get(lvl, T["muted"])
        self.sh_status.setText(tr(key, **kw))
        self.sh_status.setStyleSheet("color:%s; font-weight:600;" % col)
        self.sh_sw.setChecked(bool(cfg.get("share_on")))
        self.sh_sw.setEnabled(sh.state != "stopping")
        n, ago = sh.traffic()
        self.sh_traffic.setVisible(sh.state == "on")
        self.sh_dns_reset.setEnabled(True)
        if sh.state == "on":
            if n is None:                                      # tun2socks was started quiet: counting begins after a reconnect
                self.sh_traffic.setText(tr("sh_traffic_off"))
            else:
                self.sh_traffic.setText(tr("sh_traffic_n", n=n, s=ago if ago is not None else 0) if n else tr("sh_traffic_none"))
            self.sh_traffic.setStyleSheet("color:%s; font-size:9pt; font-weight:600;" % (T["ok"] if n else T["warn"]))
        pa = sh.proxy_addr if sh.state == "on" else None
        self.sh_proxy.setVisible(bool(pa))
        if pa:
            self.sh_proxy.setText(tr("sh_proxy_info", ip=pa[0], port=pa[1]))
        a = cfg.get("share_in")
        o = a if cfg.get("share_same") else cfg.get("share_out")
        self.sh_flow.setText(tr("sh_flow", a=a, b=o) if a and o else tr("sh_flow_none"))
        self.sidebar.share_box.refresh()

    def share_toggle(self, on):
        b = self.b
        if b.share.state == "stopping":                        # still switching off: a click now would switch it on again
            self.refresh_share()
            return
        if on:
            import tun
            if not tun.available():
                b.say("t_tun_missing")
                b.cfg["share_on"] = False
                self.refresh_share()
                return
            newly = not b.cfg.get("tun")
            if newly:
                b.set_cfg("tun", True)
                b.cfg["tun_auto"] = True               # remembered: undone if TUN does not work here
                b.save()
                b.say("t_share_tun")
                if getattr(self, "tun_cb", None) is not None:
                    self.tun_cb.blockSignals(True)
                    self.tun_cb.setChecked(True)
                    self.tun_cb.blockSignals(False)
            if newly and b.state == "on":                      # reconnect so that the TUN adapter exists
                b.cfg["share_on"] = True
                b.save()
                b.disconnect()
                b.connect()
            else:
                b.share.request(True)
        else:
            b.share.request(False)
        self.refresh_share()

    def tun_test(self):
        """Try TUN for a few seconds and show why it does or does not start (the report is also copied)."""
        self.tun_test_btn.setEnabled(False)
        self.tun_test_btn.setText(tr("tun_testing"))
        import threading
        import tun

        def work():
            try:
                rep = tun.diagnose()
            except Exception as e:                              # noqa: BLE001
                rep = "TUN report failed: %s" % e
            self.bridge.sig_text.emit(rep)
        threading.Thread(target=work, daemon=True).start()

    def tun_report(self, rep):
        self.tun_test_btn.setEnabled(True)
        self.tun_test_btn.setText(tr("tun_test"))
        ReportDialog(self, tr("tun_test"), tr("tun_report_copied"), rep).exec()

    def copy_log(self):
        """The activity log (what happened, in order) in a window with Copy / Save."""
        ReportDialog(self, tr("rep_log"), "", self.events.full_text() or "-").exec()

    def share_probe(self):
        """Measure where the VPN path breaks (core, TUN, hotspot, DNS) and show a short verdict."""
        self.sh_probe_btn.setEnabled(False)
        self.sh_probe_btn.setText(tr("sh_probing"))
        import threading
        import sharing

        def work():
            try:
                rep = sharing.probe(self.b)
            except Exception as e:                              # noqa: BLE001
                rep = "Connection test failed: %s" % e
            self.bridge.sig_probe.emit(rep)
        threading.Thread(target=work, daemon=True).start()

    def probe_report(self, rep):
        self.sh_probe_btn.setEnabled(True)
        self.sh_probe_btn.setText(tr("sh_probe"))
        verdict = rep.split("VERDICT:", 1)[-1].strip() if "VERDICT:" in rep else ""
        ReportDialog(self, tr("sh_probe"), verdict, rep).exec()

    def share_same(self, v):
        """One Wi-Fi adapter receives the internet and shares it (a separate mode from input -> output)."""
        from sharing import inputs
        b = self.b
        b.set_cfg("share_same", bool(v))
        if v:                                                  # the input must be a Wi-Fi adapter
            cur = next((a for a in b.share.adapters if a["name"] == b.cfg.get("share_in")), None)
            if not cur or cur["kind"] != "wifi":
                w = next((a for a in inputs(b.share.adapters, bool(b.cfg.get("share_all"))) if a["kind"] == "wifi"), None)
                if w:
                    b.cfg["share_in"] = w["name"]
                    b.save()
        self.fill_share()
        self.share_restart()

    def share_all(self, v):
        self.b.set_cfg("share_all", bool(v))
        self.fill_share()

    def share_report(self):
        """A report of the adapters (and what Windows says about every network device), shown in a window."""
        import threading
        import sharing
        self.sh_rep_btn.setEnabled(False)

        def work():
            try:
                pnp = sharing.pnp_lines(self.b.share.ps)
            except Exception:                                   # noqa: BLE001
                pnp = None
            try:
                hosted = sharing.hosted_info()[1]
            except Exception:                                   # noqa: BLE001
                hosted = None
            cur = next((a for a in self.b.share.adapters if a["name"] == self.b.cfg.get("share_in")), None)
            diag = sharing.hotspot_diag(self.b.share.ps, cur["guid"] if cur else "")
            self.bridge.sig_copy.emit(sharing.report(self.b.share.adapters, pnp=pnp, hosted=hosted, diag=diag))
        threading.Thread(target=work, daemon=True).start()

    def copy_report(self, rep):
        self.sh_rep_btn.setEnabled(True)
        ReportDialog(self, tr("sh_report"), "", rep).exec()

    def share_restart(self):
        sh = self.b.share
        if sh.state in ("on", "error") and self.b.cfg.get("share_on") and self.b.state == "on":
            sh.stop(quiet=True)
            sh.start()

    def share_pick(self, which, name):
        self.b.cfg["share_in" if which == "in" else "share_out"] = name or ""
        self.b.save()
        self.fill_share()
        self.share_restart()

    def share_creds(self, explicit=False):
        cfg = self.b.cfg
        ssid, pw = self.sh_ssid.text().strip(), self.sh_pass.text()
        if (ssid, pw) == (cfg.get("share_ssid"), cfg.get("share_pass")):
            if explicit:
                self.share_msg("sh_saved", "ok")
            return
        from sharing import check_credentials, ShareError
        try:
            check_credentials(ssid, pw)
        except ShareError as e:
            self.share_msg(e.key, "bad")
            return                                          # keep what was typed so it can be fixed
        cfg["share_ssid"], cfg["share_pass"] = ssid, pw
        self.b.save()
        live = self.b.share.state in ("on", "error") and cfg.get("share_on") and self.b.state == "on"
        self.share_msg("sh_saved_restart" if live else "sh_saved", "ok")
        self.share_restart()

    def share_msg(self, key, level):
        self.sh_msg.setText(tr(key))
        self.sh_msg.setStyleSheet("color:%s; font-weight:600;" % T["ok" if level == "ok" else "bad"])

    def share_newpass(self):
        from sharing import new_password
        self.sh_pass.setText(new_password())
        self.share_creds(True)

    def share_dns_reset(self):
        """Set the DNS of the input adapter back to automatic (an older Zdgate may have left 1.1.1.1 / 8.8.8.8 there)."""
        name = self.b.cfg.get("share_in") or ""
        if not name:
            return
        ans = QMessageBox.question(self, APP_TITLE, tr("sh_dns_reset_ask", name=name))
        if ans != QMessageBox.StandardButton.Yes:
            return
        import threading
        self.sh_dns_reset.setEnabled(False)

        def work():
            ok = False
            try:
                ok = self.b.share.reset_dns(name)
            finally:
                self.b.say("t_dns_reset_ok" if ok else "t_dns_reset_fail", name=name)
                self.bridge.sig.emit("share")
        threading.Thread(target=work, daemon=True).start()

    def share_engine(self, i):
        self.b.set_cfg("share_engine", self.sh_engine.itemData(i))
        self.sh_src.setEnabled(self.sh_engine.itemData(i) in ("windows", "auto"))      # the tunnel choice belongs to the Windows engine
        self.share_restart()

    def share_driver(self):
        """Ask Windows whether the Wi-Fi drivers can make a hosted network (the own engine needs it)."""
        import threading
        import sharing
        self.sh_drv_btn.setEnabled(False)
        self.sh_drv_btn.setText(tr("sh_probing"))

        def work():
            try:
                out, res = sharing.hosted_info()
            except Exception as e:                              # noqa: BLE001
                out, res = "failed: %s" % e, []
            known = [ok for _n, ok in res if ok is not None]
            head = tr("sh_driver_yes") if any(known) else (tr("sh_driver_no") if known else tr("sh_driver_unknown"))
            lines = ["%s: %s" % (n or "(adapter)", {True: "supported", False: "NOT supported", None: "not stated"}[ok]) for n, ok in res]
            self.bridge.sig_driver.emit(head + "\n" + "\n".join(lines + ["", out]))
        threading.Thread(target=work, daemon=True).start()

    def driver_report(self, rep):
        self.sh_drv_btn.setEnabled(True)
        self.sh_drv_btn.setText(tr("sh_driver_check"))
        head, _, body = rep.partition("\n")
        ReportDialog(self, tr("sh_driver_check"), head, body).exec()

    def share_src(self, i):
        self.b.set_cfg("share_src", self.sh_src.itemData(i))
        self.share_restart()

    def share_band(self, i):
        self.b.set_cfg("share_band", self.sh_band.itemData(i))
        self.share_restart()

    def build_stats(self):
        page = QWidget()
        page.setLayoutDirection(self.pdir())
        lay = QVBoxLayout(page)
        lay.setContentsMargins(22, 16, 22, 12)
        lay.setSpacing(10)
        title = QLabel(tr("stats"))
        title.setFont(pill_font(14, True))
        lay.addWidget(title)
        tl = QHBoxLayout()
        tl.setSpacing(10)
        tl.addWidget(TrafficCard(self, "down"))
        tl.addWidget(TrafficCard(self, "up"))
        lay.addLayout(tl)
        lay.addWidget(StatsCanvas(self), 1)
        self.events = EventLog(self)
        lay.addWidget(self.events)
        return page

    # ---- importing
    def test_all(self):
        links = [l for g in self.b.cfg["groups"] for l in self.b.real_links(g)]
        if links:
            self.b.ping_links(links)

    def browse_file(self):
        path, _ = QFileDialog.getOpenFileName(self, tr("open_file_title"), "", tr("file_filter"))
        if not path:
            return
        try:
            with open(path, "rb") as f:
                text = f.read(5 * 1024 * 1024).decode("utf-8-sig", "replace")
        except OSError:
            self.b.say("file_empty")
            return
        if self.b.detect_import(text):
            self.b.import_text(text)
            self.goto(0)
        else:
            self.b.say("file_empty")

    def paste_clip(self):
        text = (QApplication.clipboard().text() or "").strip()
        if text and self.b.detect_import(text):
            self.b.import_text(text)
            self.goto(0)
        else:
            self.b.say("t_no_links")

    def qr_import(self):
        d = ImportDialog(self, tr("add_title"), tr("add_hint"), qr=True)
        d.read_qr()
        txt = d.edit.toPlainText().strip()
        if txt:
            self.b.import_text(txt)
            self.goto(0)

    def toggle_max(self):
        if self.isMaximized():
            self.showNormal()
        else:
            self.showMaximized()

    def apply_max(self):
        m = self.isMaximized()
        if m == self.maxed:
            return
        self.maxed = m
        k = 0 if m else SHADOW
        self.layout().setContentsMargins(k, k, k, k)
        self.update()
        for w in self.findChildren(QWidget):
            if isinstance(w, (RootFrame, TitleBar, Sidebar, IconButton)):
                w.update()

    def build_settings(self):
        sc = FitScroll()
        sc.setWidgetResizable(True)
        page = QWidget()
        sc.setWidget(page)
        page.setAutoFillBackground(False)
        sc.viewport().setAutoFillBackground(False)
        page.setLayoutDirection(self.pdir())
        outer = QVBoxLayout(page)
        outer.setContentsMargins(22, 16, 22, 16)
        outer.setSpacing(12)
        b = self.b
        title = QLabel(tr("settings"))
        title.setFont(pill_font(14, True))
        outer.addWidget(title)
        card = QFrame()
        card.setObjectName("card")
        card.setMaximumWidth(700)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)
        crow = QHBoxLayout()
        crow.addStretch(1)
        crow.addWidget(card, 100)
        crow.addStretch(1)
        outer.addLayout(crow)

        def combo(label, items, current, cb):
            lay.addWidget(QLabel(label))
            c = QComboBox()
            for text, val in items:
                c.addItem(text, val)
            for i in range(c.count()):
                if c.itemData(i) == current:
                    c.setCurrentIndex(i)
            c.activated.connect(lambda i: cb(c.itemData(i)))
            lay.addWidget(c)

        def check(label, key, hint=None, after=None):
            cb_ = QCheckBox(label)
            cb_.setChecked(bool(b.cfg.get(key)))

            def changed(v):
                if after and not after(bool(v)):
                    cb_.blockSignals(True)
                    cb_.setChecked(False)
                    cb_.blockSignals(False)
                    return
                b.set_cfg(key, bool(v))
            cb_.toggled.connect(changed)
            lay.addWidget(cb_)
            if hint:
                h = QLabel(hint)
                h.setWordWrap(True)
                h.setStyleSheet("color:%s; font-size:9pt;" % T["faint"])
                lay.addWidget(h)
            return cb_

        def spin(label, key, lo, hi):
            lay.addWidget(QLabel(label))
            s = QSpinBox()
            s.setRange(lo, hi)
            s.setValue(int(b.cfg[key]))
            s.valueChanged.connect(lambda v: b.set_cfg(key, int(v)))
            lay.addWidget(s)

        combo(tr("language"), [("فارسی", "fa"), ("English", "en")], b.cfg["lang"], self.set_language)
        combo(tr("theme"), [(tr("dark"), "dark"), (tr("light"), "light")], b.cfg["theme"], self.set_theme)
        combo(tr("mode"), [(tr("mode_system"), "system"), (tr("mode_proxy"), "proxy")], b.cfg["mode"],
              lambda v: b.set_cfg("mode", v))
        self.tun_cb = check(tr("tun"), "tun", tr("tun_hint"), after=self.tun_toggle)
        self.tun_test_btn = QPushButton(tr("tun_test"))
        self.tun_test_btn.clicked.connect(self.tun_test)
        tl = QHBoxLayout()
        tl.addWidget(self.tun_test_btn)
        tl.addStretch(1)
        lay.addLayout(tl)
        check(tr("bypass_ir"), "bypass_ir")
        check(tr("auto_switch"), "auto_switch")
        combo(tr("switch_mode"), [(tr("sm_stable"), "stable"), (tr("sm_balanced"), "balanced"), (tr("sm_fast"), "fast")],
              b.cfg.get("switch_mode", "stable"), lambda v: b.set_cfg("switch_mode", v))
        check(tr("compat"), "compat", tr("compat_hint"))
        check(tr("kill_switch"), "kill_switch", tr("kill_switch_hint"))
        check(tr("fast_dns"), "fast_dns", tr("fast_dns_hint"))
        spin(tr("scan_every"), "interval", 5, 600)
        spin(tr("gain"), "gain_pct", 5, 90)
        check(tr("tray"), "close_to_tray")
        check(tr("clip_watch"), "watch_clipboard")
        if sys.platform.startswith("win"):
            pc = QCheckBox(tr("protocols"))
            pc.setChecked(b.protocols_registered())
            pc.toggled.connect(self.protocol_toggle)
            lay.addWidget(pc)
            rp = QPushButton(tr("repair"))
            rp.clicked.connect(self.repair)
            lay.addWidget(rp)
        tb = QPushButton(tr("show_tutorial"))
        tb.clicked.connect(self.show_onboarding)
        lay.addWidget(tb)
        sh = QLabel(tr("shortcuts_text"))
        sh.setWordWrap(True)
        sh.setStyleSheet("color:%s; font-size:9pt;" % T["faint"])
        lay.addWidget(sh)
        outer.addStretch(1)
        return sc


    def fill_filters(self):
        codes = []
        for g in self.b.cfg["groups"]:
            for l in g["links"]:
                if self.b.is_real(l):
                    c = parse_country(self.b.get_info(l)["name"])[0]
                    if c and c not in codes:
                        codes.append(c)
        self.fbox.blockSignals(True)
        self.fbox.clear()
        self.fbox.addItem(tr("f_all"), "all")
        self.fbox.addItem(tr("f_alive"), "alive")
        for c in sorted(codes):
            self.fbox.addItem(c.upper(), c)
        i = self.fbox.findData(self.flt)
        self.fbox.setCurrentIndex(i if i >= 0 else 0)
        self.fbox.blockSignals(False)

    def on_query(self, text):
        self.query = text
        self.model.rebuild()

    def on_filter(self, v):
        self.flt = v or "all"
        self.model.rebuild()

    def focus_search(self):
        self.goto(0)
        self.search.setFocus()
        self.search.selectAll()

    def setup_shortcuts(self):
        def sc(keys, fn):
            q = QShortcut(QKeySequence(keys), self)
            q.setContext(Qt.ShortcutContext.WindowShortcut)
            q.activated.connect(fn)
        sc("Ctrl+Return", self.b.power)
        sc("Ctrl+Enter", self.b.power)
        sc("Ctrl+F", self.focus_search)
        sc("Ctrl+N", self.add_dialog)
        sc("Ctrl+O", self.browse_file)
        sc("Ctrl+,", self.toggle_settings)
        sc("Ctrl+I", self.toggle_stats)
        sc("Esc", self.escape)

    def escape(self):
        if self.stack.currentIndex() != 0:
            self.goto(0)
        elif self.search.hasFocus() and self.search.text():
            self.search.clear()
        elif self.search.hasFocus():
            self.view.setFocus()

    def show_onboarding(self):
        OnboardingDialog(self).exec()

    def maybe_onboard(self):
        if not self.b.cfg.get("onboarded") and not self.b.cfg["groups"]:
            QTimer.singleShot(600, self.show_onboarding)

    # ---- actions
    def toggle_settings(self):
        self.goto(0 if self.stack.currentIndex() == 1 else 1)

    def toggle_stats(self):
        self.goto(0 if self.stack.currentIndex() == 2 else 2)

    def set_language(self, v):
        self.b.set_cfg("lang", v)
        self.rebuild_keep_settings()

    def set_theme(self, v):
        self.b.set_cfg("theme", v)
        self.rebuild_keep_settings()

    def rebuild_keep_settings(self):
        self.build()
        self.goto(1)
        if self.tray:
            self.update_tray_menu()

    def tun_toggle(self, on):
        if on:
            import tun
            if not tun.available():
                self.b.say("t_tun_missing")
                return False
        return True

    def protocol_toggle(self, on):
        exe = '"%s"' % sys.executable if getattr(sys, "frozen", False) else \
            '"%s" "%s"' % (sys.executable, os.path.abspath(sys.argv[0]))
        self.b.register_protocols(on, exe)

    def repair(self):
        import tun
        tun.repair_network()
        self.b.say("t_repaired")

    def add_dialog(self):
        d = ImportDialog(self, tr("add_title"), tr("add_hint"), qr=True)
        if d.exec():
            self.b.import_text(d.edit.toPlainText())

    def free_dialog(self):
        d = ImportDialog(self, tr("free_title"), tr("free_hint"))
        if d.exec():
            self.b.import_free(d.edit.toPlainText())

    def conn_report(self, links):
        """Step by step connection report of the given servers, shown live and copied at the end."""
        if self._rep_running:
            if self._live is not None:                     # a report is still running: show it again
                self._live.show()
                self._live.raise_()
                self._live.activateWindow()
            return
        import threading
        import connreport
        self._rep_running = True
        self._rep_cancel = threading.Event()
        self._live = LiveReportDialog(self, tr("rep_conn"), tr("rep_conn_hint"), self._rep_cancel)
        self._live.show()
        cancel, links = self._rep_cancel, list(links)

        def work():
            try:
                connreport.run(self.b, links, emit=self.bridge.sig_live.emit, cancel=cancel, app_version=APP_VERSION)
            except Exception as e:                              # noqa: BLE001
                self.bridge.sig_live.emit("The report failed: %s" % e)
            self.bridge.sig_live_done.emit("")
        threading.Thread(target=work, daemon=True).start()

    def live_add(self, line):
        if self._live is not None:
            self._live.add(line)

    def live_done(self, _x):
        self._rep_running = False
        if self._live is not None:
            self._live.finish()
            self._live.show()                              # it may have been closed meanwhile: bring it back
            self._live.raise_()

    def group_action(self, key, g):
        b = self.b
        if key == "test":
            b.test_group(g)
        elif key == "report":
            self.conn_report(b.real_links(g))
        elif key == "sort":
            b.sort_group(g)
        elif key == "dead":
            b.toggle_dead(g)
        elif key == "update":
            b.update_group(g)
        elif key == "edit":
            d = EditDialog(self, g)
            if d.exec():
                b.edit_group(g["id"], d.name.text(), d.url.text(), d.iv.currentData())
        elif key == "delete":
            sel = b.checked_links(g["id"])
            if sel:
                if QMessageBox.question(self, APP_TITLE, tr("confirm_delete", n=len(sel))) == \
                        QMessageBox.StandardButton.Yes:
                    b.delete_links(g["id"], sel)
            elif QMessageBox.question(self, APP_TITLE, tr("delete_group_q")) == QMessageBox.StandardButton.Yes:
                b.delete_group(g["id"])

    # ---- backend notifications
    def on_notify(self, kind):
        if kind == "traffic":
            for w in self.findChildren(TrafficCard):
                w.update()
            if self.b.state == "on":
                self.hero.update()
                self.info.update()
            return
        self.dirty.add(kind)

    def flush(self):
        d, self.dirty = self.dirty, set()
        if "list" in d:
            self.fill_filters()
            self.model.rebuild()
        if "hero" in d or "list" in d:
            self.hero.update()
            self.info.update()
            if self.tray:
                self.update_tray_menu()
        if "events" in d:
            self.refresh_events()
        if "toast" in d and self.b.toast_msg:
            key, kw = self.b.toast_msg
            self.toast.setText(tr(key, **kw))
            self.toast_until = time.time() + 5
        if "share" in d:
            self.fill_share()
        if "admin" in d:
            self.ask_admin()
        self.tick_tray()
        if self.toast_until and time.time() > self.toast_until:
            self.toast.setText("")
            self.toast_until = 0

    def refresh_events(self):
        self.events.update()

    def ask_admin(self):
        r = QMessageBox.question(self, tr("admin_title"), tr("admin_text"))
        if r == QMessageBox.StandardButton.Yes:
            single = getattr(self, "single", None)
            if single:
                single.close()
            if self.b.relaunch_admin():
                self.b.shutdown()
                self.quitting = True
                QApplication.quit()
            elif single:
                single.reopen()
                self.b.say("t_need_admin")

    # ---- clipboard
    def check_clipboard(self):
        b = self.b
        if not b.cfg.get("watch_clipboard"):
            return
        text = (QApplication.clipboard().text() or "").strip()
        if not text or text == self.clip_text or text in self.clip_seen or len(text) > 200000:
            return
        self.clip_text = text
        if any(g.get("url") == text for g in b.cfg["groups"]):
            return
        kind = b.detect_import(text)
        if not kind:
            return
        if kind[0] == "links":
            links, _ = extract_links(text)
            known = {l for g in b.cfg["groups"] for l in g["links"]}
            if all(l in known for l in links):
                return
            label = tr("kind_links", n=kind[1])
        else:
            label = tr("kind_sub")
        self.banner_lbl.setText(tr("clip_banner", kind=label))
        self.banner.show()

    def banner_import(self):
        text = self.clip_text
        self.clip_seen.add(text)
        self.banner.hide()
        self.b.import_text(text)

    # ---- tray / window state
    def setup_tray(self):
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(self.app_icon, self)
        self.tray.setToolTip(APP_TITLE)
        self.tray_menu = QMenu()
        self.act_status = QAction(self)
        self.act_status.setEnabled(False)
        self.tray_menu.addAction(self.act_status)
        self.tray_menu.addSeparator()
        self.act_show = QAction(self)
        self.act_power = QAction(self)
        self.act_quit = QAction(self)
        self.act_show.triggered.connect(self.show_window)
        self.act_power.triggered.connect(self.b.power)
        self.act_quit.triggered.connect(self.quit_app)
        for a in (self.act_show, self.act_power):
            self.tray_menu.addAction(a)
        self.tray_menu.addSeparator()
        self.tray_menu.addAction(self.act_quit)
        self.tray.setContextMenu(self.tray_menu)
        self.tray.activated.connect(lambda r: self.show_window() if r in (
            QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick) else None)
        self.update_tray_menu()
        self.tray.show()

    def status_text(self):
        b = self.b
        if b.recovering:
            return tr("reconnecting")
        if b.state == "on":
            link = (b.conn or (None, None))[1]
            info = b.get_info(link) if link else None
            name = parse_country(info["name"])[1] if info else ""
            ms = ("  %d ms" % b.cur_ping) if b.cur_ping is not None else ""
            return "%s  %s%s\n↓ %s/s  ↑ %s/s" % (tr("connected"), name, ms, fmt_bytes(b.down_rate), fmt_bytes(b.up_rate))
        return tr("connecting") if b.state == "busy" else tr("not_connected")

    def tick_tray(self):
        if not self.tray:
            return
        now = time.time()
        if now - getattr(self, "_tray_t", 0) < 1.0:
            return
        self._tray_t = now
        txt = APP_TITLE + "\n" + self.status_text()
        if txt != getattr(self, "_tray_txt", None):
            self._tray_txt = txt
            self.tray.setToolTip(txt)
            self.act_status.setText(self.status_text().replace("\n", "  ·  "))

    def update_tray_menu(self):
        self._tray_t = 0
        self.act_status.setText(self.status_text().replace("\n", "  ·  "))
        self.act_show.setText(tr("show"))
        self.act_power.setText(tr("disconnect") if self.b.state == "on" else tr("connect"))
        self.act_quit.setText(tr("quit"))

    def show_window(self):
        self.b.hidden = False
        self.showNormal()
        self.raise_()
        self.activateWindow()
        self.model.rebuild()

    def quit_app(self):
        self.quitting = True
        self.close()

    def showEvent(self, e):
        super().showEvent(e)
        self.fix_taskbar()

    def fix_taskbar(self):
        """Frameless windows need explicit styles to keep a taskbar button and to be minimizable."""
        if not sys.platform.startswith("win"):
            return
        try:
            import ctypes
            u = ctypes.windll.user32
            u.GetWindowLongPtrW.restype = ctypes.c_ssize_t
            u.GetWindowLongPtrW.argtypes = [ctypes.c_void_p, ctypes.c_int]
            u.SetWindowLongPtrW.restype = ctypes.c_ssize_t
            u.SetWindowLongPtrW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_ssize_t]
            hwnd = int(self.winId())
            st = u.GetWindowLongPtrW(hwnd, -16)
            u.SetWindowLongPtrW(hwnd, -16, st | 0x00020000 | 0x00080000)       # MINIMIZEBOX | SYSMENU
            ex = u.GetWindowLongPtrW(hwnd, -20)
            u.SetWindowLongPtrW(hwnd, -20, (ex | 0x00040000) & ~0x00000080)    # APPWINDOW, not TOOLWINDOW
            u.SetWindowPos(ctypes.c_void_p(hwnd), None, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0004 | 0x0020)
        except Exception:                                                  # noqa: BLE001
            pass

    def minimize(self):
        """Minimize to the taskbar (never closes or hides the window)."""
        try:
            if sys.platform.startswith("win"):
                import ctypes
                ctypes.windll.user32.ShowWindow(int(self.winId()), 6)       # SW_MINIMIZE
                self.b.hidden = True
                return
        except Exception:                                                  # noqa: BLE001
            pass
        self.showMinimized()

    def closeEvent(self, e):
        _log_crash("closeEvent spontaneous=%s quitting=%s\n%s" % (
            e.spontaneous(), self.quitting, "".join(traceback.format_stack(limit=6))))
        if not self.quitting and self.b.cfg.get("close_to_tray") and self.tray is not None \
                and self.tray.isVisible():
            e.ignore()
            self.b.hidden = True
            self.hide()
            return
        self.b.shutdown()
        if self.tray:
            self.tray.hide()
        e.accept()
        QApplication.quit()

    def changeEvent(self, e):
        if e.type() == QEvent.Type.WindowStateChange:
            self.b.hidden = self.isMinimized()
            self.apply_max()
        super().changeEvent(e)

    def handle_args(self, args):
        shown = False
        for a in args:
            if a.lower().startswith(SCHEMES):
                self.b.import_text(a)
                shown = True
            elif a == "--autoconnect" and self.b.sel and self.b.state == "off":
                self.b.connect()
        if shown:
            self.show_window()


class Single:
    """One running instance; later starts hand their arguments (vless:// links) to the first."""

    def __init__(self, name):
        self.name = name
        self.server = None
        self.cb = None

    def send(self, args):
        s = QLocalSocket()
        s.connectToServer(self.name)
        if s.waitForConnected(400):
            s.write("\n".join(args).encode("utf-8"))
            s.waitForBytesWritten(1000)
            s.disconnectFromServer()
            return True
        return False

    def listen(self, cb):
        self.cb = cb
        self.reopen()

    def reopen(self):
        QLocalServer.removeServer(self.name)
        self.server = QLocalServer()
        self.server.newConnection.connect(self._conn)
        self.server.listen(self.name)

    def close(self):
        if self.server:
            self.server.close()

    def _conn(self):
        s = self.server.nextPendingConnection()
        if s is None:
            return
        s.waitForReadyRead(500)
        data = bytes(s.readAll()).decode("utf-8", "replace")
        s.disconnectFromServer()
        if self.cb:
            self.cb([x for x in data.split("\n") if x])


def run_qt(argv):
    if sys.platform.startswith("win"):
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Zdgate.Client")
        except Exception:
            pass
    app = QApplication(argv[:1])
    app.setApplicationName(APP_TITLE)
    app.setQuitOnLastWindowClosed(False)
    f = QFont(FONT)
    f.setPointSizeF(10)
    app.setFont(f)
    icon = QIcon(os.path.join(_base_dir(), "zvpn.ico"))
    app.setWindowIcon(icon)
    user = os.environ.get("USERNAME") or os.environ.get("USER") or "u"
    single = Single("ZGate-single-" + user)
    rest = argv[1:]
    if os.environ.get("ZGATE_NO_SINGLE") != "1" and single.send(rest or ["--show"]):
        return 0
    backend = Backend()
    win = MainWindow(backend, icon)
    backend.notify_cb = lambda k: win.bridge.sig.emit(k)
    win.single = single
    single.listen(lambda args: (win.show_window(), win.handle_args(args)))
    backend.start()
    win.show()
    win.handle_args(rest)
    return app.exec()


def main():
    argv = sys.argv
    if "--classic" in argv or not HAVE_QT:
        return _classic()
    try:
        try:
            import faulthandler
            from engine import DATA_DIR
            global _FH
            _FH = open(os.path.join(DATA_DIR, "native-crash.log"), "a")
            faulthandler.enable(_FH)
        except Exception:                                                  # noqa: BLE001
            pass
        sys.excepthook = lambda t, v, tb: _log_crash("".join(traceback.format_exception(t, v, tb)))
        return run_qt(argv)
    except Exception:                                                    # noqa: BLE001
        _log_crash(traceback.format_exc())
        return _classic()


if __name__ == "__main__":
    sys.exit(main() or 0)
