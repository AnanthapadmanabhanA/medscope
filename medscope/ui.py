"""Shared terminal-UI helpers: colour detection and ANSI colouring.

Zero hard dependencies (ANSI is written directly; colorama is used only if
present, to fix Windows consoles). Colour is applied only on an interactive
terminal and never when NO_COLOR / MEDSCOPE_NO_COLOR is set, so piped output
(JSON, CSV, `| jq`) stays clean.
"""
from __future__ import annotations

import os
import sys

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"

# severity -> RGB (matches the hero SVG and wadoscope's family palette)
SEVERITY_RGB = {
    "critical": (255, 107, 107),
    "high": (255, 146, 43),
    "medium": (255, 212, 59),
    "low": (120, 206, 255),
    "info": (139, 148, 158),
    "": (139, 148, 158),
}
STATUS_RGB = {
    "affected": (255, 107, 107),
    "review": (255, 212, 59),
    "not-affected": (90, 170, 120),
}
PRODUCT_RGB = (88, 166, 255)
ACCENT_RGB = (70, 230, 200)
WARN_RGB = (255, 178, 44)


def is_tty(stream) -> bool:
    try:
        return bool(stream.isatty())
    except Exception:
        return False


def _truecolor() -> bool:
    return os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit")


def want_color(stream, force_off: bool = False) -> bool:
    if force_off:
        return False
    if os.environ.get("NO_COLOR") or os.environ.get("MEDSCOPE_NO_COLOR"):
        return False
    if not is_tty(stream):
        return False
    try:                                   # fix ANSI on Windows terminals
        import colorama
        colorama.just_fix_windows_console()
    except Exception:
        pass
    return True


def fg(rgb) -> str:
    """Foreground escape: truecolour if advertised, else nearest xterm-256 cube."""
    r, g, b = rgb
    if _truecolor():
        return f"\x1b[38;2;{r};{g};{b}m"
    q = lambda v: round(v / 255 * 5)
    return f"\x1b[38;5;{16 + 36 * q(r) + 6 * q(g) + q(b)}m"


def c(s: str, rgb, color: bool, bold: bool = False) -> str:
    if not color:
        return s
    return (BOLD if bold else "") + fg(rgb) + s + RESET


def d(s: str, color: bool) -> str:
    return (DIM + s + RESET) if color else s


def severity_rgb(sev: str):
    return SEVERITY_RGB.get((sev or "").lower(), SEVERITY_RGB[""])


def status_rgb(status: str):
    return STATUS_RGB.get(status, SEVERITY_RGB[""])
