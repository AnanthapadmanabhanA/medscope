"""Startup banner: a colourful ANSI wordmark, sibling to wadoscope's.

Rules (so the banner never breaks real use):
  * printed to **stderr** — stdout stays clean for piped results;
  * colour only on an interactive terminal, never when NO_COLOR is set;
  * 24-bit truecolour when advertised (COLORTERM), else a 256-colour fallback;
  * non-interactive (pipe / redirect / CI) gets one compact line, no art;
  * silenced with ``--no-banner`` or ``MEDSCOPE_NO_BANNER=1``.
"""
from __future__ import annotations

import os
import sys
import time
from typing import Optional

from . import ui
from .banner_art import WORDMARK_LINES
from .version import __version__

# teal -> cyan -> blue -> violet (medical sibling of wadoscope's gradient)
STOPS = [(70, 230, 200), (58, 160, 255), (110, 120, 255), (168, 74, 255)]
_WORD_W = max(len(l) for l in WORDMARK_LINES)
_TAGLINE = "medical-protocol fingerprint → CVE recon"
_PROTOCOLS = ["fhir", "dicomweb", "dimse", "hl7"]
_PROTO_PALETTE = [(88, 255, 206), (120, 206, 255), (182, 150, 255), (255, 170, 230)]
_WARN = "read-only · authorized testing only"
BANNER = f"medscope v{__version__} — {_TAGLINE} (authorized testing only)"


def _flag_off() -> bool:
    return bool(os.environ.get("MEDSCOPE_NO_BANNER")) or "--no-banner" in sys.argv


def _grad(t: float):
    if t <= 0:
        return STOPS[0]
    if t >= 1:
        return STOPS[-1]
    seg = t * (len(STOPS) - 1)
    i = int(seg)
    f = seg - i
    a, b = STOPS[i], STOPS[i + 1]
    return tuple(round(a[j] + (b[j] - a[j]) * f) for j in range(3))


def _grad_line(s: str, color: bool, width: int) -> str:
    if not color:
        return s
    out, last = [], None
    span = max(width - 1, 1)
    for i, ch in enumerate(s):
        code = ui.fg(_grad(i / span))
        if code != last:
            out.append(code)
            last = code
        out.append(ch)
    out.append(ui.RESET)
    return "".join(out)


def _protocols(color: bool) -> str:
    sep = ui.d(" · ", color)
    toks = [ui.c(n, _PROTO_PALETTE[i % len(_PROTO_PALETTE)], color)
            for i, n in enumerate(_PROTOCOLS)]
    return sep.join(toks)


def show(stream=None, animate: Optional[bool] = None) -> None:
    """Print the startup banner. Safe to call unconditionally."""
    if _flag_off():
        return
    stream = stream if stream is not None else sys.stderr

    if not ui.is_tty(stream):               # pipe / redirect / CI: one tidy line
        print(BANNER, file=stream)
        return

    try:
        color = ui.want_color(stream)
        help_req = any(a in ("-h", "--help") for a in sys.argv)
        if animate is None:
            animate = not help_req
        step = 0.03 if animate else 0.0

        stream.write("\n")
        for line in WORDMARK_LINES:
            stream.write(_grad_line(line, color, _WORD_W) + "\n")
            stream.flush()
            if step:
                time.sleep(step)
        stream.write(_grad_line("━" * _WORD_W, color, _WORD_W) + "\n")

        glyph = ui.c("✚", ui.ACCENT_RGB, color, bold=True)
        head = ui.c(_TAGLINE, ui.ACCENT_RGB, color, bold=True)
        ver = ui.d(f" · v{__version__}", color)
        warn = ui.c(f"⚠ {_WARN}", ui.WARN_RGB, color)

        stream.write(f"  {glyph} {head}{ver}\n")
        stream.write(f"    {_protocols(color)}\n")
        stream.write(f"    {warn}\n\n")
        stream.flush()
    except Exception:                       # never let the banner break a command
        try:
            print(BANNER, file=stream)
        except Exception:
            pass
