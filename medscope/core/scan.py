"""Orchestration: run a fingerprint probe and attach matched advisories.

Kept free of argparse/printing so it can be unit-tested and reused.
"""
from __future__ import annotations

from . import data, match
from .model import Finding, ProductVersion


def build_finding(target: str, fingerprint: ProductVersion) -> Finding:
    """Attach advisory matches to an already-obtained fingerprint (no network)."""
    f = Finding(target=target, reachable=True, fingerprint=fingerprint)
    if fingerprint.identified:
        advisories = data.advisories_for(fingerprint.product)
        f.matches = match.match_all(fingerprint, advisories)
    return f


def scan_fhir(target: str, *, verify_tls: bool = True,
              timeout: float = 10.0) -> Finding:
    """Full FHIR scan for one target. Network happens only here."""
    from ..fingerprint import fhir
    from ..web.client import HttpClient

    try:
        with HttpClient(target, verify_tls=verify_tls, timeout=timeout) as client:
            fp = fhir.probe(client)
    except Exception as exc:               # network/TLS/parse failure
        return Finding(target=target, reachable=False,
                       detail=f"{type(exc).__name__}: {exc}")

    if fp.extra.get("status") not in (None, 200):
        return Finding(
            target=target, reachable=True, fingerprint=fp,
            detail=f"/metadata returned HTTP {fp.extra.get('status')}",
        )
    return build_finding(target, fp)


def scan_dicomweb(target: str, *, verify_tls: bool = True,
                  timeout: float = 10.0) -> Finding:
    """Full DICOMweb/PACS scan for one target. Network happens only here."""
    from ..fingerprint import dicomweb
    from ..web.client import HttpClient

    try:
        with HttpClient(target, verify_tls=verify_tls, timeout=timeout) as client:
            fp = dicomweb.probe(client)
    except Exception as exc:
        return Finding(target=target, reachable=False,
                       detail=f"{type(exc).__name__}: {exc}")
    return build_finding(target, fp)
