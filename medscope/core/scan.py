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


def scan_dimse(host: str, port: int = 104, *, calling_aet: str = "MEDSCOPE",
               called_aet: str = "ANY-SCP", timeout: float = 10.0) -> Finding:
    """Full DIMSE scan for one target. Network happens only here."""
    from ..fingerprint import dimse

    target = f"{host}:{port}"
    try:
        fp = dimse.probe(host, port, calling_aet=calling_aet,
                         called_aet=called_aet, timeout=timeout)
    except Exception as exc:
        return Finding(target=target, reachable=False,
                       detail=f"{type(exc).__name__}: {exc}")

    if not fp.identified and fp.extra.get("association") == "rejected-or-aborted":
        return Finding(target=target, reachable=True, fingerprint=fp,
                       detail="association rejected/aborted — the SCP may require "
                              "a specific called AE title (try --called-aet)")
    return build_finding(target, fp)
