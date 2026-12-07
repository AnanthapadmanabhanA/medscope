"""Render a Finding as a human table (optionally coloured) or machine JSON."""
from __future__ import annotations

import json

from .. import ui
from .model import Finding

_STATUS_LABEL = {
    "affected": "AFFECTED",
    "review": "REVIEW",
    "not-affected": "ok",
}


def to_dict(f: Finding) -> dict:
    fp = f.fingerprint
    return {
        "target": f.target,
        "reachable": f.reachable,
        "detail": f.detail,
        "fingerprint": None if fp is None else {
            "protocol": fp.protocol,
            "product": fp.product,
            "version": fp.version,
            "confidence": fp.confidence,
            "raw_name": fp.raw_name,
            "raw_version": fp.raw_version,
            "extra": fp.extra,
        },
        "cves": [
            {
                "cve": m.advisory.cve,
                "status": m.status,
                "severity": m.advisory.severity,
                "summary": m.advisory.summary,
                "reason": m.reason,
                "url": m.advisory.url,
            }
            for m in f.matches
        ],
    }


def to_json(findings: list) -> str:
    return json.dumps([to_dict(f) for f in findings], indent=2)


def to_table(f: Finding, color: bool = False) -> str:
    lines = []
    lines.append(f"Target:  {ui.c(f.target, ui.ACCENT_RGB, color, bold=True)}")
    if not f.reachable:
        lines.append(f"  {ui.c('unreachable', (255,107,107), color)} — {f.detail}")
        return "\n".join(lines)

    fp = f.fingerprint
    if fp is None or not fp.identified:
        raw = (fp.raw_name if fp else "") or "(none reported)"
        lines.append(f"  protocol : {fp.protocol if fp else '?'}")
        lines.append(f"  product  : {ui.d('unidentified', color)}  "
                     f"(reported name: {raw})")
        if f.detail:
            lines.append(f"  note     : {f.detail}")
        if fp and fp.extra:
            lines.append(f"  details  : {ui.d(_fmt_extra(fp.extra), color)}")
        return "\n".join(lines)

    lines.append(f"  protocol : {fp.protocol}")
    lines.append(f"  product  : {ui.c(fp.product, ui.PRODUCT_RGB, color, bold=True)}"
                 f"  {ui.d('(' + fp.confidence + ')', color)}")
    ver = fp.version or "not reported"
    lines.append(f"  version  : {ver}   {ui.d('[name=' + repr(fp.raw_name) + ']', color)}")
    if fp.extra:
        lines.append(f"  details  : {ui.d(_fmt_extra(fp.extra), color)}")

    if not f.matches:
        lines.append("  CVEs     : " + ui.d(
            "none recorded in medscope's DB for this product — "
            "review NVD/vendor advisories manually", color))
        return "\n".join(lines)

    lines.append("  CVEs     :")
    for m in f.matches:
        label = _STATUS_LABEL.get(m.status, m.status)
        label_c = ui.c(f"[{label:8}]", ui.status_rgb(m.status), color,
                       bold=(m.status == "affected"))
        sev = (m.advisory.severity or "?").upper()
        sev_c = ui.c(sev, ui.severity_rgb(m.advisory.severity), color)
        lines.append(f"    {label_c} {m.advisory.cve}  ({sev_c})")
        lines.append(f"               {ui.d(m.reason, color)}")
        lines.append(f"               {ui.d(m.advisory.url, color)}")
    return "\n".join(lines)


def _fmt_extra(extra: dict) -> str:
    return ", ".join(f"{k}={v}" for k, v in extra.items())


def summary(findings: list, color: bool = False) -> str:
    """One-line run summary across all findings."""
    n = len(findings)
    affected = sum(1 for f in findings if f.affected)
    review = sum(1 for f in findings if f.review and not f.affected)
    unreached = sum(1 for f in findings if not f.reachable)
    parts = [ui.d(f"{n} target" + ("s" if n != 1 else ""), color)]
    parts.append(ui.c(f"{affected} affected", ui.STATUS_RGB["affected"], color,
                      bold=bool(affected)) if affected
                 else ui.d("0 affected", color))
    parts.append(ui.c(f"{review} review", ui.STATUS_RGB["review"], color)
                 if review else ui.d("0 review", color))
    if unreached:
        parts.append(ui.d(f"{unreached} unreachable", color))
    bar = ui.d("──", color)
    return f"{bar} " + ui.d(" · ", color).join(parts) + f" {bar}"
