"""Orchestration: run a fingerprint probe, attach matched advisories, and (by
default) assess read-only exposure posture.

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


def scan_fhir(target: str, *, verify_tls: bool = True, timeout: float = 10.0,
              posture: bool = True) -> Finding:
    """Full FHIR scan for one target. Network happens only here."""
    from ..fingerprint import fhir
    from ..web.client import HttpClient

    try:
        with HttpClient(target, verify_tls=verify_tls, timeout=timeout) as client:
            status, doc = fhir.fetch_capability(client)
            if doc is None:
                return Finding(
                    target=target, reachable=True,
                    fingerprint=ProductVersion(protocol="fhir",
                                               extra={"status": status}),
                    detail=f"/metadata returned HTTP {status}",
                )
            fp = fhir.parse_capability_statement(doc)
            finding = build_finding(target, fp)
            if posture:
                notes = fhir.posture_from_capability(doc)
                notes += fhir.probe_unauth_query(client)
                notes += fhir.probe_smart_config(client)
                finding.posture = notes
            return finding
    except Exception as exc:               # network/TLS/parse failure
        return Finding(target=target, reachable=False,
                       detail=f"{type(exc).__name__}: {exc}")


def scan_dicomweb(target: str, *, verify_tls: bool = True, timeout: float = 10.0,
                  posture: bool = True) -> Finding:
    """Full DICOMweb/PACS scan for one target. Network happens only here."""
    from ..fingerprint import dicomweb
    from ..web.client import HttpClient

    try:
        with HttpClient(target, verify_tls=verify_tls, timeout=timeout) as client:
            fp = dicomweb.probe(client)
            finding = build_finding(target, fp)
            if posture:
                notes = []
                if "httpServerSecure" in fp.extra:
                    notes += dicomweb.posture_from_system(
                        {"IsHttpServerSecure": fp.extra["httpServerSecure"]})
                notes += dicomweb.probe_unauth_qido(client)
                finding.posture = notes
            return finding
    except Exception as exc:
        return Finding(target=target, reachable=False,
                       detail=f"{type(exc).__name__}: {exc}")


def scan_dimse(host: str, port: int = 104, *, calling_aet: str = "MEDSCOPE",
               called_aet: str = "ANY-SCP", timeout: float = 10.0,
               posture: bool = True) -> Finding:
    """Full DIMSE scan for one target. Network happens only here."""
    from ..fingerprint import dimse

    target = f"{host}:{port}"
    try:
        if posture:
            fp, notes = dimse.enumerate_and_posture(
                host, port, calling_aet=calling_aet, called_aet=called_aet,
                timeout=timeout)
        else:
            fp = dimse.probe(host, port, calling_aet=calling_aet,
                             called_aet=called_aet, timeout=timeout)
            notes = []
    except Exception as exc:
        return Finding(target=target, reachable=False,
                       detail=f"{type(exc).__name__}: {exc}")

    if not fp.identified and fp.extra.get("association") == "rejected-or-aborted":
        return Finding(target=target, reachable=True, fingerprint=fp,
                       detail="association rejected/aborted — the SCP may require "
                              "a specific called AE title (try --called-aet)")
    finding = build_finding(target, fp)
    finding.posture = notes
    return finding


def scan_hl7v2(host: str, port: int = 2575, *, sending_app: str = "MEDSCOPE",
               timeout: float = 10.0, posture: bool = True) -> Finding:
    """Full HL7 v2 scan for one target (active MLLP query). Network only here."""
    from ..fingerprint import hl7v2

    target = f"{host}:{port}"
    try:
        fp = hl7v2.probe(host, port, sending_app=sending_app, timeout=timeout)
    except Exception as exc:
        return Finding(target=target, reachable=False,
                       detail=f"{type(exc).__name__}: {exc}")

    responded = fp.extra.get("response") != "none"
    if not fp.identified and not responded:
        return Finding(target=target, reachable=True, fingerprint=fp,
                       detail="connected but no HL7 reply (listener may not ACK "
                              "queries); try capturing a message and --file")
    finding = build_finding(target, fp)
    if posture:
        finding.posture = hl7v2.posture_responded(responded)
    return finding


def scan_hl7v2_file(path: str) -> Finding:
    """Fully passive HL7 fingerprint of a captured message file. No network."""
    from ..fingerprint import hl7v2

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        return Finding(target=path, reachable=False,
                       detail=f"{type(exc).__name__}: {exc}")
    return build_finding(path, hl7v2.fingerprint_message(text))
