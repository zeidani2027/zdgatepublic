"""Custom Tk widgets: title-bar buttons, rounded buttons, toggle, popup menu, text helpers."""
import time
import tkinter as tk
import tkinter.font as tkfont

import gfx
import theme
from theme import mix, px


def ellipsize(text, font, maxw):
    if maxw <= 12:
        return ""
    if font.measure(text) <= maxw:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if font.measure(text[:mid] + "…") <= maxw:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo].rstrip() + "…"


class IconBtn(tk.Canvas):
    """Title-bar icon button: min | max | restore | close | gear."""

    def __init__(self, parent, kind, th, command, w=46, h=38, bg=None):
        self.base_bg = bg or th["bg"]
        self.W, self.H = px(w), px(h)
        super().__init__(parent, width=self.W, height=self.H, bg=self.base_bg, highlightthickness=0,
                         bd=0, cursor="hand2")
        self.kind, self.th, self.command, self.hover = kind, th, command, False
        self.bind("<Enter>", lambda e: self._set(True))
        self.bind("<Leave>", lambda e: self._set(False))
        self.bind("<Button-1>", lambda e: self.command())
        self.draw()

    def _set(self, v):
        self.hover = v
        self.draw()

    def set_kind(self, kind):
        self.kind = kind
        self.draw()

    def draw(self):
        th = self.th
        close = self.kind == "close"
        bgc = (th["close"] if close else th["hover"]) if self.hover else self.base_bg
        fg = "#FFFFFF" if (close and self.hover) else (th["text"] if self.hover else th["muted"])
        self.configure(bg=bgc)
        self.delete("all")
        self._ph = gfx.icon(self.kind, self.W, self.H, fg, theme.SCALE, bgc)
        self.create_image(0, 0, image=self._ph, anchor="nw")


class RBtn(tk.Canvas):
    """Rounded button. kind: accent | soft | ghost."""

    def __init__(self, parent, text, command, th, kind="ghost", h=30, pad=14, font=None,
                 bg=None, width=None):
        self.font = font or tkfont.Font(family="Segoe UI", size=10)
        self.W = px(width) if width else self.font.measure(text) + 2 * px(pad)
        self.H = px(h)
        super().__init__(parent, width=self.W, height=self.H, bg=bg or th["bg"], highlightthickness=0,
                         bd=0, cursor="hand2")
        self.text, self.command, self.th, self.kind = text, command, th, kind
        self.hover = False
        self.bind("<Enter>", lambda e: self._set(True))
        self.bind("<Leave>", lambda e: self._set(False))
        self.bind("<Button-1>", lambda e: self.command())
        self.draw()

    def _set(self, v):
        self.hover = v
        self.draw()

    def set_kind(self, kind):
        self.kind = kind
        self.draw()

    def draw(self):
        th, hov = self.th, self.hover
        if self.kind == "accent":
            fill = mix("#FFFFFF", th["accent"], .15) if hov else th["accent"]
            fg, outline = th["btn_text"], fill
        elif self.kind == "soft":
            fill = mix(th["accent"], th["accent_bg"], .14) if hov else th["accent_bg"]
            fg, outline = th["accent_text"], fill
        else:
            fill = th["hover"] if hov else th["panel"]
            fg, outline = th["text"], th["border"]
        self.delete("all")
        self._ph = gfx.rrect(self.W, self.H, self.H / 2, fill, outline, theme.fpx(1))
        self.create_image(0, 0, image=self._ph, anchor="nw")
        self.create_text(self.W / 2, self.H / 2, text=self.text, fill=fg, font=self.font)


class Toggle(tk.Canvas):
    def __init__(self, parent, th, value, command, bg):
        super().__init__(parent, width=px(42), height=px(24), bg=bg, highlightthickness=0, bd=0,
                         cursor="hand2")
        self.th, self.value, self.command = th, bool(value), command
        self.bind("<Button-1>", self.flip)
        self.draw()

    def flip(self, e=None):
        self.value = not self.value
        self.draw()
        self.command(self.value)

    def draw(self):
        th = self.th
        self.delete("all")
        self._ph = gfx.toggle(self.value, theme.SCALE, th["accent"], th["ring_off"])
        self.create_image(0, 0, image=self._ph, anchor="nw")


class Popup:
    """Themed dropdown/context menu. items: (label, command[, danger]) or None for a divider."""
    current = None

    def __init__(self, root, th, items, x, y, font, checked=None, align_right=False):
        if Popup.current:
            Popup.current.close()
        Popup.current = self
        self.root, self.th, self.t0 = root, th, time.time()
        self.armed = []
        top = self.top = tk.Toplevel(root)
        top.withdraw()
        top.overrideredirect(True)
        top.configure(bg=th["border"])
        body = tk.Frame(top, bg=th["panel"])
        body.pack(padx=1, pady=1)
        width = max([len(i[0]) for i in items if i] + [14]) + 6
        for it in items:
            if it is None:
                tk.Frame(body, bg=th["border"], height=1).pack(fill="x", padx=px(8), pady=px(4))
                continue
            label, cmd = it[0], it[1]
            danger = len(it) > 2 and it[2]
            fg = th["bad"] if danger else th["text"]
            lb = tk.Label(body, text=("✓  " if checked == label else "     ") + label
                          if checked is not None else label, anchor="w", bg=th["panel"], fg=fg,
                          font=font, padx=px(14), pady=px(6), width=width, cursor="hand2")
            lb.pack(fill="x")
            lb.bind("<Enter>", lambda e, w=lb: w.configure(bg=th["hover"]))
            lb.bind("<Leave>", lambda e, w=lb: w.configure(bg=th["panel"]))
            lb.bind("<Button-1>", lambda e, c=cmd: self.pick(c))
        top.update_idletasks()
        w, h = top.winfo_reqwidth(), top.winfo_reqheight()
        sw, sh = top.winfo_screenwidth(), top.winfo_screenheight()
        if align_right:
            x -= w
        x = max(0, min(x, sw - w - 8))
        y = max(0, min(y, sh - h - 8))
        top.geometry("+%d+%d" % (x, y))
        top.deiconify()
        top.lift()
        try:
            top.focus_force()
        except tk.TclError:
            pass
        top.bind("<Escape>", lambda e: self.close())
        top.bind("<FocusOut>", self._focus_out)
        root.after(200, self._arm)

    def _arm(self):
        if Popup.current is self and self.top.winfo_exists():
            self.armed.append(self.root.bind("<Button-1>", lambda e: self.close(), add="+"))

    def _focus_out(self, e):
        if time.time() - self.t0 > 0.25:
            self.close()

    def pick(self, cmd):
        self.close()
        self.root.after(10, cmd)

    def close(self):
        if Popup.current is self:
            Popup.current = None
        for fid in self.armed:
            try:
                self.root.unbind("<Button-1>", fid)
            except tk.TclError:
                pass
        self.armed = []
        try:
            self.top.destroy()
        except tk.TclError:
            pass
