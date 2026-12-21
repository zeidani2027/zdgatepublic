"""Color palettes for Zdgate (dark and light)."""

DARK = {
    "name": "dark",
    "bg": "#0E1524", "panel": "#141D31", "panel2": "#1A2540", "hover": "#202D4D",
    "border": "#26345A", "text": "#EEF3FB", "muted": "#A9B7D0", "faint": "#7A8AA8",
    "accent": "#4C8DFF", "accent_bg": "#16294D", "accent_text": "#8DB8FF",
    "ok": "#34D399", "warn": "#FBBF24", "bad": "#F87171",
    "ring_off": "#2A3856", "btn_text": "#FFFFFF", "close": "#E5484D",
}

LIGHT = {
    "name": "light",
    "bg": "#F3F6FB", "panel": "#FFFFFF", "panel2": "#F5F8FD", "hover": "#EDF2FB",
    "border": "#E1E8F3", "text": "#1A2542", "muted": "#5E6C87", "faint": "#98A4BA",
    "accent": "#2563E0", "accent_bg": "#E9F0FD", "accent_text": "#2563E0",
    "ok": "#22A06B", "warn": "#E08A00", "bad": "#E5484D",
    "ring_off": "#D7E0F0", "btn_text": "#FFFFFF", "close": "#E5484D",
}

THEMES = {"dark": DARK, "light": LIGHT}

# UI scale factor (1.0 = 96 DPI). Set once at startup from the screen DPI.
SCALE = 1.0


def set_scale(s):
    global SCALE
    SCALE = max(0.75, min(4.0, float(s)))


def px(v):
    """Logical pixels -> device pixels (int)."""
    return int(round(v * SCALE))


def fpx(v):
    """Logical pixels -> device pixels (float)."""
    return v * SCALE


def mix(c1, c2, t):
    """Blend c1 over c2 with weight t (0..1) -> '#rrggbb'."""
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(int(round(x * t + y * (1 - t))) for x, y in zip(a, b))
