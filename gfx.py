"""Anti-aliased drawing for ZGate.

Tk canvas shapes have jagged edges, so every curved shape is drawn with Pillow at 4x size,
scaled down with a high-quality filter, and shown as a Tk image. All sizes here are DEVICE
pixels (already multiplied by the UI scale); S is the scale factor for logical constants.
"""
import base64
import io
import math
import threading
import tkinter as tk

from PIL import Image, ImageDraw

K = 4
LANCZOS = getattr(getattr(Image, "Resampling", Image), "LANCZOS")


def rgba(c, a=255):
    if not c:
        return None
    return (int(c[1:3], 16), int(c[3:5], 16), int(c[5:7], 16), a)


def _photo(im):
    buf = io.BytesIO()
    im.save(buf, "PNG", compress_level=1)
    return tk.PhotoImage(data=base64.b64encode(buf.getvalue()))


def _canvas(w, h):
    w, h = max(1, int(w)), max(1, int(h))
    im = Image.new("RGBA", (w * K, h * K), (0, 0, 0, 0))
    return im, ImageDraw.Draw(im), w, h


def _finish(im, w, h):
    return _photo(im.resize((w, h), LANCZOS))


def _dot(d, x, y, r, col):
    d.ellipse((x - r, y - r, x + r, y + r), fill=col)


def rrect(w, h, r, fill=None, outline=None, ow=0.0):
    """Rounded rectangle, optional border of width ow."""
    im, d, w, h = _canvas(w, h)
    W, H = im.size
    ff, fo, r = rgba(fill), rgba(outline), r * K
    if fo and ow:
        d.rounded_rectangle((0, 0, W - 1, H - 1), radius=r, fill=fo)
        o = ow * K
        d.rounded_rectangle((o, o, W - 1 - o, H - 1 - o), radius=max(0, r - o), fill=ff or (0, 0, 0, 0))
    elif ff:
        d.rounded_rectangle((0, 0, W - 1, H - 1), radius=r, fill=ff)
    return _finish(im, w, h)


def dot(diam, color):
    im, d, w, h = _canvas(diam, diam)
    d.ellipse((0, 0, im.size[0] - 1, im.size[1] - 1), fill=rgba(color))
    return _finish(im, w, h)


def chevron(kind, s, color):
    im, d, w, h = _canvas(s, s)
    c, u = im.size[0] / 2, im.size[0] * 0.28
    pts = {"down": [(c - u, c - u * .5), (c + u, c - u * .5), (c, c + u * .6)],
           "right": [(c - u * .5, c - u), (c - u * .5, c + u), (c + u * .6, c)]}[kind]
    d.polygon(pts, fill=rgba(color))
    return _finish(im, w, h)


def usage(diam, frac, track, color, lw):
    """Small circular progress (subscription traffic)."""
    im, d, w, h = _canvas(diam, diam)
    W, o = im.size[0], int(round(lw * K))
    d.ellipse((0, 0, W - 1, W - 1), outline=rgba(track), width=o)
    if frac > 0.003:
        a1 = -90 + 359.9 * min(frac, 1.0)
        d.arc((0, 0, W - 1, W - 1), -90, a1, fill=rgba(color), width=o)
        r, c = (W - o) / 2, W / 2
        for a in (-90, a1):
            _dot(d, c + r * math.cos(math.radians(a)), c + r * math.sin(math.radians(a)), o / 2, rgba(color))
    return _finish(im, w, h)


def _arc_arrow(d, cx, cy, r, p0, p1, wd, color, head, half):
    """Clockwise arc from angle p0 to p1 (degrees, PIL convention) with a round start and an arrowhead."""
    col = rgba(color)
    d.arc((cx - r - wd / 2, cy - r - wd / 2, cx + r + wd / 2, cy + r + wd / 2), p0, p1, fill=col,
          width=max(1, int(round(wd))))
    a = math.radians(p0)
    _dot(d, cx + r * math.cos(a), cy + r * math.sin(a), wd / 2, col)
    a = math.radians(p1)
    x, y = cx + r * math.cos(a), cy + r * math.sin(a)
    tx, ty, nx, ny = -math.sin(a), math.cos(a), math.cos(a), math.sin(a)
    d.polygon([(x + tx * head, y + ty * head), (x + nx * half, y + ny * half), (x - nx * half, y - ny * half)],
              fill=col)


def _zline(d, c, sk, color, hw, hh, wd):
    col = rgba(color)
    pts = [(c - hw * sk, c - hh * sk), (c + hw * sk, c - hh * sk), (c - hw * sk, c + hh * sk), (c + hw * sk, c + hh * sk)]
    d.line(pts, fill=col, width=int(round(wd * sk)), joint="curve")
    for x, y in pts:
        _dot(d, x, y, wd * sk / 2, col)


_RING = {}
_B64 = {}
_WARM = set()
_LOCK = threading.Lock()
STEP = 1.5                      # degrees per cached frame
NFRAMES = int(180 / STEP)       # the two arrows are symmetric, so 180 degrees is a full cycle


def _ring_layers(S, arc, edge, disk_fill, disk_edge, zc):
    key = (S, arc, edge, disk_fill, disk_edge, zc)
    with _LOCK:
        ent = _RING.get(key)
        if ent is not None:
            return ent
        R = 112
        D = int(round((2 * R + 6) * S))
        base, d, D, _ = _canvas(D, D)
        c, sk = base.size[0] / 2, S * K
        r = R * sk
        d.ellipse((c - r, c - r, c + r, c + r), outline=rgba(edge), width=max(1, int(round(sk))))
        base = base.resize((D * 2, D * 2), LANCZOS)
        top, dt, _, _ = _canvas(D, D)
        r = 64 * sk
        dt.ellipse((c - r, c - r, c + r, c + r), fill=rgba(disk_fill), outline=rgba(disk_edge),
                   width=max(1, int(round(3 * sk))))
        _zline(dt, c, sk, zc, 20, 22, 10)
        top = top.resize((D * 2, D * 2), LANCZOS)
        arr, da, _, _ = _canvas(D, D)
        for k in (0, 180):
            p0 = -(k + 20)
            _arc_arrow(da, c, c, 88 * sk, p0, p0 + 130, 9 * sk, arc, 15 * sk, 11 * sk)
        arr = arr.resize((D * 2, D * 2), LANCZOS)
        if len(_RING) > 6:
            _RING.clear()
        ent = _RING[key] = (base, arr, top, D)
        return ent


def _ring_b64(args, idx):
    """PNG (base64) of ring frame idx. Pure Pillow, so it is safe to run in a worker thread."""
    key = (args, idx)
    hit = _B64.get(key)
    if hit is not None:
        return hit
    base, arr, top, D = _ring_layers(*args)
    bic = getattr(getattr(Image, "Resampling", Image), "BICUBIC")
    layer = arr.rotate(idx * STEP, resample=bic)
    out = Image.alpha_composite(Image.alpha_composite(base, layer), top).resize((D, D), LANCZOS)
    buf = io.BytesIO()
    out.save(buf, "PNG", compress_level=1)
    data = base64.b64encode(buf.getvalue())
    if len(_B64) > 700:
        _B64.clear()
    _B64[key] = data
    return data


def ring_idx(anim):
    return int(round((anim % 180) / STEP)) % NFRAMES


def ring(S, anim, arc, edge, disk_fill, disk_edge, zc):
    """The big status ring: thin outer circle, two rotating arrows, disk and the Z (synchronous)."""
    return tk.PhotoImage(data=_ring_b64((S, arc, edge, disk_fill, disk_edge, zc), ring_idx(anim)))


def ring_cached(S, anim, arc, edge, disk_fill, disk_edge, zc):
    """The frame if a worker has already rendered it, else None."""
    data = _B64.get(((S, arc, edge, disk_fill, disk_edge, zc), ring_idx(anim)))
    return tk.PhotoImage(data=data) if data is not None else None


def ring_prewarm(S, arc, edge, disk_fill, disk_edge, zc):
    """Render every rotation frame in the background so the animation is just an image swap."""
    args = (S, arc, edge, disk_fill, disk_edge, zc)
    if args in _WARM:
        return
    _WARM.add(args)

    def work():
        try:
            for i in range(NFRAMES):
                _ring_b64(args, i)
        except Exception:
            pass
        finally:
            _WARM.discard(args)

    threading.Thread(target=work, daemon=True).start()


def check(size, on, accent, border, tick):
    """Small rounded check box."""
    im, d, w, h = _canvas(size, size)
    W = im.size[0]
    o = max(K, int(round(1.4 * K * size / 16.0)))
    r = W * 0.26
    if on:
        d.rounded_rectangle((0, 0, W - 1, W - 1), radius=r, fill=rgba(accent))
        lw = max(K, int(round(W * 0.12)))
        pts = [(W * 0.25, W * 0.53), (W * 0.43, W * 0.70), (W * 0.76, W * 0.31)]
        d.line(pts, fill=rgba(tick), width=lw, joint="curve")
        for p in (pts[0], pts[-1]):
            _dot(d, p[0], p[1], lw / 2, rgba(tick))
    else:
        d.rounded_rectangle((0, 0, W - 1, W - 1), radius=r, fill=rgba(border))
        d.rounded_rectangle((o, o, W - 1 - o, W - 1 - o), radius=max(1, r - o), fill=(0, 0, 0, 0))
    return _finish(im, w, h)


def glyph(kind, size, color):
    """Small button glyphs: power (connect) and stop (disconnect)."""
    im, d, w, h = _canvas(size, size)
    W = im.size[0]
    c, col = W / 2, rgba(color)
    lw = max(K, int(round(W * 0.11)))
    if kind == "power":
        r = W * 0.34
        d.arc((c - r, c - r + W * 0.03, c + r, c + r + W * 0.03), -60, 240, fill=col, width=lw)
        d.line((c, W * 0.12, c, W * 0.48), fill=col, width=lw)
        for p in ((c, W * 0.12), (c, W * 0.48)):
            _dot(d, p[0], p[1], lw / 2, col)
        for a in (-60, 240):
            _dot(d, c + r * math.cos(math.radians(a)), c + W * 0.03 + r * math.sin(math.radians(a)), lw / 2, col)
    else:
        s = W * 0.27
        d.rounded_rectangle((c - s, c - s, c + s, c + s), radius=W * 0.07, fill=col)
    return _finish(im, w, h)


def app_icon(path, size):
    """The app icon (from the .ico file) scaled to `size` device pixels."""
    im = Image.open(path).convert("RGBA")
    return _photo(im.resize((int(size), int(size)), LANCZOS))


def logo(size, accent, text):
    im, d, w, h = _canvas(size, size)
    c, u = im.size[0] / 2, im.size[0] / 34.0
    for k in (0, 180):
        p0 = -(40 + k)
        _arc_arrow(d, c, c, 12 * u, p0, p0 + 110, 3 * u, accent, 6 * u, 4.2 * u)
    _zline(d, c, u, text, 5, 6, 3)
    return _finish(im, w, h)


def spark(w, h, r, panel, color, area, data, top, S):
    """Traffic card background with an area chart."""
    im, d, w, h = _canvas(w, h)
    W, H = im.size
    d.rounded_rectangle((0, 0, W - 1, H - 1), radius=r * K, fill=rgba(panel))
    gx1, gy1, gx2, gy2 = 14 * S * K, 34 * S * K, W - 14 * S * K, H - 11 * S * K
    n = len(data)
    pts = [(gx1 + (gx2 - gx1) * i / (n - 1), gy2 - (gy2 - gy1) * min(max(v, 0) / top, 1.0)) for i, v in enumerate(data)]
    d.polygon([(gx1, gy2)] + pts + [(gx2, gy2)], fill=rgba(area))
    lw = max(K, int(round(1.8 * S * K)))
    d.line(pts, fill=rgba(color), width=lw, joint="curve")
    for p in (pts[0], pts[-1]):
        _dot(d, p[0], p[1], lw / 2, rgba(color))
    return _finish(im, w, h)


def toggle(on, S, on_col, off_col):
    w, h = int(round(42 * S)), int(round(24 * S))
    im, d, w, h = _canvas(w, h)
    u = S * K
    d.rounded_rectangle((1 * u, 3 * u, 41 * u, 21 * u), radius=9 * u, fill=rgba(on_col if on else off_col))
    x = (31 if on else 11) * u
    d.ellipse((x - 7 * u, 5 * u, x + 7 * u, 19 * u), fill=(255, 255, 255, 255))
    return _finish(im, w, h)


def icon(kind, w, h, color, S, bg):
    """Title-bar glyphs: min | max | restore | close | gear."""
    im, d, w, h = _canvas(w, h)
    cx, cy, u = im.size[0] / 2, im.size[1] / 2, S * K
    lw = max(K, int(round(max(1, round(S)) * K)))
    col = rgba(color)
    if kind == "min":
        d.line((cx - 6 * u, cy, cx + 6 * u, cy), fill=col, width=lw)
    elif kind == "max":
        d.rectangle((cx - 5 * u, cy - 5 * u, cx + 5 * u, cy + 5 * u), outline=col, width=lw)
    elif kind == "restore":
        d.rectangle((cx - 3 * u, cy - 6 * u, cx + 6 * u, cy + 3 * u), outline=col, width=lw)
        d.rectangle((cx - 6 * u, cy - 3 * u, cx + 3 * u, cy + 6 * u), outline=col, width=lw, fill=rgba(bg))
    elif kind == "close":
        d.line((cx - 5.5 * u, cy - 5.5 * u, cx + 5.5 * u, cy + 5.5 * u), fill=col, width=lw)
        d.line((cx - 5.5 * u, cy + 5.5 * u, cx + 5.5 * u, cy - 5.5 * u), fill=col, width=lw)
    elif kind == "gear":
        ro, rr, rh, n = 9.6 * u, 7.4 * u, 3.1 * u, 8
        pts = []
        for i in range(n):
            a = 360.0 / n * i
            for da, rad in ((-15.5, rr), (-9.0, ro), (9.0, ro), (15.5, rr)):
                t = math.radians(a + da)
                pts.append((cx + rad * math.cos(t), cy + rad * math.sin(t)))
        mask = Image.new("L", im.size, 0)
        md = ImageDraw.Draw(mask)
        md.polygon(pts, fill=255)
        md.ellipse((cx - rr, cy - rr, cx + rr, cy + rr), fill=255)
        md.ellipse((cx - rh, cy - rh, cx + rh, cy + rh), fill=0)
        layer = Image.new("RGBA", im.size, col[:3] + (0,))
        layer.putalpha(mask)
        im = Image.alpha_composite(im, layer)
    return _finish(im, w, h)
