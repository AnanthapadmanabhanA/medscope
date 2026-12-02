"""Render a Finding as a human table or machine JSON."""
from __future__ import annotations

import json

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


def to_table(f: Finding) -> str:
    lines = []
    lines.append(f"Target:  {f.target}")
    if not f.reachable:
        lines.append(f"  unreachable — {f.detail}")
        return "\n".join(lines)

    fp = f.fingerprint
    if fp is None or not fp.identified:
        raw = (fp.raw_name if fp else "") or "(none reported)"
        lines.append(f"  protocol : {fp.protocol if fp else '?'}")
        lines.append(f"  product  : unidentified  (reported name: {raw})")
        if fp and fp.extra:
            lines.append(f"  details  : {fp.extra}")
        return "\n".join(lines)

    lines.append(f"  protocol : {fp.protocol}")
    lines.append(f"  product  : {fp.product}  ({fp.confidence})")
    lines.append(f"  version  : {fp.version or 'not reported'}"
                 f"   [name={fp.raw_name!r}]")
    if fp.extra:
        extra = ", ".join(f"{k}={v}" for k, v in fp.extra.items())
        lines.append(f"  details  : {extra}")

    if not f.matches:
        lines.append("  CVEs     : none recorded in medscope's DB for this "
                     "product — review NVD/vendor advisories manually")
        return "\n".join(lines)

    lines.append("  CVEs     :")
    for m in f.matches:
        label = _STATUS_LABEL.get(m.status, m.status)
        sev = (m.advisory.severity or "?").upper()
        lines.append(f"    [{label:8}] {m.advisory.cve}  ({sev})")
        lines.append(f"               {m.reason}")
        lines.append(f"               {m.advisory.url}")
    return "\n".join(lines)
