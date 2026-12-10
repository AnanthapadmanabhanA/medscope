"""HL7 v2 fingerprinting from an MSH (and, when present, SFT) segment.

Two signals, in order of reliability:

1. **SFT segment** (HL7 2.5+) — explicit software identity:
   SFT-1 Software Vendor Organization, SFT-2 Software Certified Version or
   Release Number, SFT-3 Software Product Name. When present this gives the
   product AND its version directly — the strongest HL7 signal.
2. **MSH-3 Sending Application** — a best-effort product hint. It is
   channel-configurable (an integration engine often rewrites it), so it is
   treated as a weak signal: it can identify a product but rarely a version.

MSH-12 carries the HL7 *version* (e.g. 2.5.1), which is the message grammar, not
the product version; it is reported as context only.

The parser is pure (message text -> ProductVersion). HL7 identification is
genuinely weaker than DICOM/FHIR: without an SFT segment you usually get a
product guess and no version, i.e. a "review", which is reported honestly.
"""
from __future__ import annotations

from typing import Optional

from ..core.data import load_signatures
from ..core.model import PostureNote, ProductVersion

PROTOCOL = "hl7v2"


def _segments(text: str):
    # HL7 segments are CR-separated; tolerate LF/CRLF from files.
    norm = text.replace("\r\n", "\r").replace("\n", "\r")
    return [s for s in norm.split("\r") if s.strip()]


def _msh_field(parts, n: int) -> str:
    # MSH-1 is the field separator itself, so MSH-N (N>=2) is parts[N-1].
    idx = n - 1
    return parts[idx] if 0 <= idx < len(parts) else ""


def _seg_field(parts, n: int) -> str:
    # Non-MSH segment: field N is parts[N] (parts[0] is the segment name).
    return parts[n] if 0 <= n < len(parts) else ""


def _first_component(field: str) -> str:
    return field.split("^", 1)[0].strip() if field else ""


def _match_product(name: str) -> Optional[str]:
    if not name:
        return None
    table = load_signatures().get(PROTOCOL, {}) or {}
    low = name.lower()
    for token, product in table.items():
        if token.lower() in low:
            return product
    return None


def fingerprint_message(text: str) -> ProductVersion:
    """Pure: a raw HL7 v2 message (or ACK) -> ProductVersion."""
    pv = ProductVersion(protocol=PROTOCOL)
    segs = _segments(text)
    if not segs:
        return pv

    sending_app = sending_facility = hl7_version = ""
    sft_vendor = sft_version = sft_product = ""

    for seg in segs:
        parts = seg.split("|")
        name = parts[0].strip().upper() if parts else ""
        if name == "MSH":
            sending_app = _first_component(_msh_field(parts, 3))
            sending_facility = _first_component(_msh_field(parts, 4))
            hl7_version = _first_component(_msh_field(parts, 12))
        elif name == "SFT" and not sft_product and not sft_vendor:
            sft_vendor = _first_component(_seg_field(parts, 1))
            sft_version = _first_component(_seg_field(parts, 2))
            sft_product = _first_component(_seg_field(parts, 3))

    if sending_app:
        pv.raw_name = sending_app
    if hl7_version:
        pv.extra["hl7Version"] = hl7_version
    if sending_app:
        pv.extra["sendingApp"] = sending_app
    if sending_facility:
        pv.extra["sendingFacility"] = sending_facility
    if sft_vendor:
        pv.extra["sftVendor"] = sft_vendor
    if sft_product:
        pv.extra["sftProduct"] = sft_product

    # Prefer the SFT segment (explicit product + version), then MSH-3.
    product = (_match_product(sft_product) or _match_product(sft_vendor)
               or _match_product(sending_app))
    pv.product = product

    if sft_product or sft_vendor:
        pv.raw_name = sft_product or sft_vendor
    if sft_version:
        pv.version = sft_version
        pv.raw_version = sft_version

    if product and pv.version:
        pv.confidence = "confirmed"
    elif product:
        pv.confidence = "likely"           # product hinted (usually via MSH-3), no version
    elif sending_app or sft_product:
        pv.confidence = "unconfirmed"
    else:
        pv.confidence = "unknown"
    return pv


def probe(host: str, port: int, *, sending_app: str = "MEDSCOPE",
          timeout: float = 10.0) -> ProductVersion:
    """Thin read-only probe: send one QBP query over MLLP, fingerprint the reply."""
    from ..hl7.mllp import probe as mllp_probe

    reply = mllp_probe(host, port, timeout=timeout, sending_app=sending_app)
    if not reply:
        pv = ProductVersion(protocol=PROTOCOL)
        pv.extra["response"] = "none"
        return pv
    return fingerprint_message(reply)


def posture_responded(responded: bool) -> list:
    """Pure: an ACK to an unauthenticated MLLP query is itself an exposure signal."""
    if responded:
        return [PostureNote(
            "unauth-ack", "exposed", "low",
            "the MLLP listener accepted and replied to an unauthenticated message "
            "(no transport authentication on the interface)")]
    return []
