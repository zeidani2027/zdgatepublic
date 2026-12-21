"""Country detection from a server name + small vector flags drawn with QPainter.

Windows has no flag emoji (they show up as two letters), so flags are painted by hand.
"""
import re

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen, QPolygonF

H = {  # horizontal stripes, top to bottom
    "DE": ["#000000", "#DD0000", "#FFCE00"], "NL": ["#AE1C28", "#FFFFFF", "#21468B"],
    "RU": ["#FFFFFF", "#0039A6", "#D52B1E"], "AT": ["#ED2939", "#FFFFFF", "#ED2939"],
    "HU": ["#CE2939", "#FFFFFF", "#477050"], "BG": ["#FFFFFF", "#00966E", "#D62612"],
    "LT": ["#FDB913", "#006A44", "#C1272D"], "LU": ["#ED2939", "#FFFFFF", "#00A2E1"],
    "EE": ["#0072CE", "#000000", "#FFFFFF"], "LV": ["#9E3039", "#FFFFFF", "#9E3039"],
    "PL": ["#FFFFFF", "#DC143C"], "UA": ["#0057B7", "#FFD700"], "ID": ["#FF0000", "#FFFFFF"],
    "IR": ["#239F40", "#FFFFFF", "#DA0000"], "IN": ["#FF9933", "#FFFFFF", "#138808"],
    "ES": ["#AA151B", "#F1BF00", "#F1BF00", "#AA151B"], "AM": ["#D90012", "#0033A0", "#F2A800"],
    "SK": ["#FFFFFF", "#0B4EA2", "#EE1C25"], "SI": ["#FFFFFF", "#005DA4", "#ED1C24"],
    "RS": ["#C6363C", "#0C4076", "#FFFFFF"], "HR": ["#FF0000", "#FFFFFF", "#171796"],
    "YE": ["#CE1126", "#FFFFFF", "#000000"], "IQ": ["#CE1126", "#FFFFFF", "#000000"],
    "EG": ["#CE1126", "#FFFFFF", "#000000"], "TH": ["#A51931", "#F4F5F8", "#2D2A4A", "#F4F5F8", "#A51931"],
    "CZ": ["#FFFFFF", "#D7141A"],
}
V = {  # vertical stripes, left to right
    "FR": ["#0055A4", "#FFFFFF", "#EF4135"], "IT": ["#009246", "#FFFFFF", "#CE2B37"],
    "IE": ["#169B62", "#FFFFFF", "#FF883E"], "BE": ["#000000", "#FDDA24", "#EF3340"],
    "RO": ["#002B7F", "#FCD116", "#CE1126"], "MD": ["#0046AE", "#FFD200", "#CC092F"],
    "NG": ["#008751", "#FFFFFF", "#008751"], "PE": ["#D91023", "#FFFFFF", "#D91023"],
}
CROSS = {  # background, cross colour, inner colour or None
    "SE": ("#006AA7", "#FECC02", None), "FI": ("#FFFFFF", "#003580", None),
    "NO": ("#BA0C2F", "#FFFFFF", "#00205B"), "DK": ("#C8102E", "#FFFFFF", None),
    "IS": ("#02529C", "#FFFFFF", "#DC1E35"),
}
NAMES = {
    "germany": "DE", "deutschland": "DE", "آلمان": "DE", "netherlands": "NL", "holland": "NL", "هلند": "NL",
    "sweden": "SE", "سوئد": "SE", "finland": "FI", "فنلاند": "FI", "norway": "NO", "نروژ": "NO",
    "denmark": "DK", "دانمارک": "DK", "united states": "US", "usa": "US", "آمریکا": "US",
    "united kingdom": "GB", "england": "GB", "britain": "GB", "انگلیس": "GB", "بریتانیا": "GB",
    "turkey": "TR", "turkiye": "TR", "ترکیه": "TR", "france": "FR", "فرانسه": "FR", "italy": "IT",
    "ایتالیا": "IT", "spain": "ES", "اسپانیا": "ES", "russia": "RU", "روسیه": "RU", "canada": "CA",
    "کانادا": "CA", "japan": "JP", "ژاپن": "JP", "singapore": "SG", "سنگاپور": "SG", "uae": "AE",
    "emirates": "AE", "امارات": "AE", "switzerland": "CH", "سوئیس": "CH", "austria": "AT", "اتریش": "AT",
    "poland": "PL", "لهستان": "PL", "ukraine": "UA", "اوکراین": "UA", "india": "IN", "هند": "IN",
    "china": "CN", "چین": "CN", "hong kong": "HK", "هنگ کنگ": "HK", "brazil": "BR", "برزیل": "BR",
    "iran": "IR", "ایران": "IR", "ireland": "IE", "belgium": "BE", "romania": "RO", "bulgaria": "BG",
    "lithuania": "LT", "latvia": "LV", "estonia": "EE", "luxembourg": "LU", "czech": "CZ", "iceland": "IS",
}
KNOWN = set(H) | set(V) | set(CROSS) | {"US", "GB", "TR", "JP", "CA", "CH", "AE", "CN", "SG", "BR", "HK"}


def parse_country(name):
    """(country code or None, name without the leading flag / country code)."""
    code, clean = None, name
    ri = [c for c in name[:6] if 0x1F1E6 <= ord(c) <= 0x1F1FF]
    if len(ri) >= 2:
        code = "".join(chr(ord(c) - 0x1F1E6 + 65) for c in ri[:2])
        clean = re.sub(r"[\U0001F1E6-\U0001F1FF]", "", name, count=2)
    else:
        m = re.match(r"^\s*([A-Za-z]{2})\s*[-|:_/·]\s*", name)
        if m and m.group(1).upper() in KNOWN:
            code, clean = m.group(1).upper(), name[m.end():]
    if code is None:
        low = name.lower()
        for k, v in NAMES.items():
            if (re.search(r"\b%s\b" % re.escape(k), low) if k.isascii() else k in low):
                code = v
                break
    clean = clean.lstrip(" -|:·_/").strip() or name
    return code, clean


def _stripes(p, r, cols, vertical):
    n = len(cols)
    for i, c in enumerate(cols):
        if vertical:
            part = QRectF(r.x() + r.width() * i / n, r.y(), r.width() / n + 0.6, r.height())
        else:
            part = QRectF(r.x(), r.y() + r.height() * i / n, r.width(), r.height() / n + 0.6)
        p.fillRect(part, QColor(c))


def _circle(p, cx, cy, rad, col):
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(col))
    p.drawEllipse(QPointF(cx, cy), rad, rad)


def _cross(p, r, col, w, cx=0.36):
    p.fillRect(QRectF(r.x(), r.y() + r.height() / 2 - w / 2, r.width(), w), QColor(col))
    p.fillRect(QRectF(r.x() + r.width() * cx - w / 2, r.y(), w, r.height()), QColor(col))


def draw_flag(p, r, code):
    """Paint a flag (or a neutral globe badge) inside QRectF r."""
    p.save()
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    clip = QPainterPath()
    clip.addRoundedRect(r, 3, 3)
    p.setClipPath(clip)
    w, h = r.width(), r.height()
    x, y = r.x(), r.y()
    if code in H:
        _stripes(p, r, H[code], False)
        if code == "CZ":
            p.setBrush(QColor("#11457E"))
            p.setPen(Qt.PenStyle.NoPen)
            p.drawPolygon(QPolygonF([QPointF(x, y), QPointF(x + w * 0.5, y + h / 2), QPointF(x, y + h)]))
    elif code in V:
        _stripes(p, r, V[code], True)
    elif code in CROSS:
        bg, fg, inner = CROSS[code]
        p.fillRect(r, QColor(bg))
        _cross(p, r, fg, h * 0.28)
        if inner:
            _cross(p, r, inner, h * 0.14)
    elif code == "CH":
        p.fillRect(r, QColor("#DA291C"))
        p.fillRect(QRectF(x + w / 2 - h * 0.09, y + h * 0.22, h * 0.18, h * 0.56), QColor("#FFFFFF"))
        p.fillRect(QRectF(x + w / 2 - h * 0.28, y + h * 0.41, h * 0.56, h * 0.18), QColor("#FFFFFF"))
    elif code == "US":
        _stripes(p, r, ["#B22234", "#FFFFFF"] * 3 + ["#B22234"], False)
        p.fillRect(QRectF(x, y, w * 0.45, h * 4 / 7), QColor("#3C3B6E"))
    elif code == "GB":
        p.fillRect(r, QColor("#012169"))
        for col, wd in (("#FFFFFF", h * 0.22), ("#C8102E", h * 0.09)):
            pen = QPen(QColor(col), wd)
            p.setPen(pen)
            p.drawLine(QPointF(x, y), QPointF(x + w, y + h))
            p.drawLine(QPointF(x + w, y), QPointF(x, y + h))
        p.setPen(Qt.PenStyle.NoPen)
        p.fillRect(QRectF(x, y + h / 2 - h * 0.17, w, h * 0.34), QColor("#FFFFFF"))
        p.fillRect(QRectF(x + w / 2 - h * 0.17, y, h * 0.34, h), QColor("#FFFFFF"))
        p.fillRect(QRectF(x, y + h / 2 - h * 0.1, w, h * 0.2), QColor("#C8102E"))
        p.fillRect(QRectF(x + w / 2 - h * 0.1, y, h * 0.2, h), QColor("#C8102E"))
    elif code == "TR":
        p.fillRect(r, QColor("#E30A17"))
        _circle(p, x + w * 0.38, y + h / 2, h * 0.27, "#FFFFFF")
        _circle(p, x + w * 0.43, y + h / 2, h * 0.22, "#E30A17")
        _circle(p, x + w * 0.60, y + h / 2, h * 0.07, "#FFFFFF")
    elif code == "JP":
        p.fillRect(r, QColor("#FFFFFF"))
        _circle(p, x + w / 2, y + h / 2, h * 0.3, "#BC002D")
    elif code == "CA":
        p.fillRect(r, QColor("#FFFFFF"))
        p.fillRect(QRectF(x, y, w * 0.25, h), QColor("#D52B1E"))
        p.fillRect(QRectF(x + w * 0.75, y, w * 0.25, h), QColor("#D52B1E"))
        _circle(p, x + w / 2, y + h / 2, h * 0.2, "#D52B1E")
    elif code == "AE":
        p.fillRect(QRectF(x + w * 0.25, y, w * 0.75, h / 3), QColor("#00732F"))
        p.fillRect(QRectF(x + w * 0.25, y + h / 3, w * 0.75, h / 3), QColor("#FFFFFF"))
        p.fillRect(QRectF(x + w * 0.25, y + 2 * h / 3, w * 0.75, h / 3), QColor("#000000"))
        p.fillRect(QRectF(x, y, w * 0.25, h), QColor("#FF0000"))
    elif code == "CN":
        p.fillRect(r, QColor("#DE2910"))
        _circle(p, x + w * 0.22, y + h * 0.3, h * 0.17, "#FFDE00")
    elif code == "HK":
        p.fillRect(r, QColor("#DE2910"))
        _circle(p, x + w / 2, y + h / 2, h * 0.22, "#FFFFFF")
    elif code == "SG":
        _stripes(p, r, ["#EF3340", "#FFFFFF"], False)
        _circle(p, x + w * 0.2, y + h * 0.25, h * 0.17, "#FFFFFF")
        _circle(p, x + w * 0.24, y + h * 0.25, h * 0.15, "#EF3340")
    elif code == "BR":
        p.fillRect(r, QColor("#009C3B"))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#FFDF00"))
        p.drawPolygon(QPolygonF([QPointF(x + w / 2, y + h * 0.1), QPointF(x + w * 0.9, y + h / 2),
                                 QPointF(x + w / 2, y + h * 0.9), QPointF(x + w * 0.1, y + h / 2)]))
        _circle(p, x + w / 2, y + h / 2, h * 0.22, "#002776")
    elif code and len(code) == 2:
        hue = (ord(code[0]) * 31 + ord(code[1]) * 17) % 360
        p.fillRect(r, QColor.fromHsl(hue, 120, 90))
        f = QFont()
        f.setPixelSize(max(int(h * 0.55), 7))
        f.setBold(True)
        p.setFont(f)
        p.setPen(QColor("#FFFFFF"))
        p.drawText(r, Qt.AlignmentFlag.AlignCenter, code)
    else:                                                   # globe
        p.fillRect(r, QColor("#3B4A6B"))
        pen = QPen(QColor("#C7D2E5"), 1.1)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        c = QPointF(x + w / 2, y + h / 2)
        rad = h * 0.36
        p.drawEllipse(c, rad, rad)
        p.drawEllipse(c, rad * 0.45, rad)
        p.drawLine(QPointF(c.x() - rad, c.y()), QPointF(c.x() + rad, c.y()))
    p.restore()
    p.save()
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(QPen(QColor(0, 0, 0, 70), 1))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(r.adjusted(0.5, 0.5, -0.5, -0.5), 3, 3)
    p.restore()
