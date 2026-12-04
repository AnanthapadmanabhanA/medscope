"""DICOM DIMSE (classic association) fingerprinting — the flagship module.

When a DICOM Application Entity accepts an association it returns, in the
A-ASSOCIATE-AC user-information, two optional-but-ubiquitous identifiers
(DICOM PS3.7 §D.3.3.2):

- **Implementation Class UID** (0002,0012) — a UID whose root identifies the
  toolkit/vendor.
- **Implementation Version Name** (0002,0013) — a free-text string that almost
  always encodes the toolkit version (``OFFIS_DCMTK_369``, ``dcm4che-5.31.0``,
  ``PYNETDICOM_304`` …).

This is the signal a pentester otherwise reads by hand with a DICOM client, and
it's available on the raw 104/11112 port before any web layer. The parser is
pure (two strings -> ProductVersion); the thin, read-only probe (one
association, immediately released — no C-STORE, no queries) is kept separate.

Note: a product built on a toolkit presents that toolkit's identifiers, so DIMSE
fingerprints the underlying TOOLKIT (e.g. Orthanc reports DCMTK). Pair it with
the dicomweb module to name the product.
"""
from __future__ import annotations

import re
from typing import Optional

from ..core.data import load_signatures
from ..core.model import ProductVersion

PROTOCOL = "dimse"


def _three_digit(d: str) -> Optional[str]:
    """'369' -> '3.6.9'. Only the unambiguous 3-digit form is trusted."""
    return f"{d[0]}.{d[1]}.{d[2]}" if len(d) == 3 else None


def _version_from_name(product: str, version_name: str) -> Optional[str]:
    """Extract a version string from the Implementation Version Name, per product.
    Returns None when it cannot be parsed confidently (caller marks 'likely')."""
    vn = (version_name or "").strip()
    if not vn:
        return None
    if product == "dcmtk":
        m = re.search(r"OFFIS_DCMTK_(\d+)", vn, re.I)
        return _three_digit(m.group(1)) if m else None
    if product == "pynetdicom":
        m = re.search(r"PYNETDICOM_(\d+)", vn, re.I)
        return _three_digit(m.group(1)) if m else None
    if product == "dcm4che":
        m = re.search(r"dcm4che-([0-9][0-9A-Za-z.\-]*)", vn, re.I)
        return m.group(1) if m else None
    if product == "pydicom":
        m = re.search(r"PYDICOM[ _-]?([0-9][\w.\-]*)", vn, re.I)
        return m.group(1) if m else None
    # generic fallback: a dotted numeric version anywhere in the string
    m = re.search(r"([0-9]+\.[0-9]+(?:\.[0-9]+)?)", vn)
    return m.group(1) if m else None


def _product_from_uid(class_uid: str) -> Optional[str]:
    cu = (class_uid or "").strip()
    if not cu:
        return None
    for root, product in (load_signatures().get(PROTOCOL, {}) or {}).items():
        if cu == root or cu.startswith(root + "."):
            return product
    return None


def _product_from_name(version_name: str) -> Optional[str]:
    vn = (version_name or "").upper()
    if "OFFIS_DCMTK" in vn:
        return "dcmtk"
    if vn.startswith("DCM4CHE"):
        return "dcm4che"
    if "PYNETDICOM" in vn:
        return "pynetdicom"
    if "PYDICOM" in vn:
        return "pydicom"
    return None


def parse_implementation(class_uid: str, version_name: str) -> ProductVersion:
    """Pure: (Implementation Class UID, Implementation Version Name) -> ProductVersion."""
    pv = ProductVersion(protocol=PROTOCOL, raw_name=version_name or "",
                        raw_version=version_name or "")
    if class_uid:
        pv.extra["implementationClassUid"] = class_uid

    # UID root is the authoritative signal; version name is the fallback id.
    product = _product_from_uid(class_uid) or _product_from_name(version_name)
    pv.product = product

    if product:
        v = _version_from_name(product, version_name)
        if v:
            pv.version = v
        pv.confidence = "confirmed" if pv.version else "likely"
    elif class_uid or version_name:
        pv.confidence = "unconfirmed"
    else:
        pv.confidence = "unknown"
    return pv


def probe(host: str, port: int, *, calling_aet: str = "MEDSCOPE",
          called_aet: str = "ANY-SCP", timeout: float = 10.0) -> ProductVersion:
    """Thin read-only probe: establish ONE association, read the implementation
    identifiers, release. No C-STORE, no query — association only."""
    try:
        from pynetdicom import AE
        from pynetdicom.sop_class import Verification
    except ImportError as exc:  # pragma: no cover - env-dependent
        raise RuntimeError(
            "pynetdicom is required for DIMSE scanning: "
            "pip install 'medscope[dicom]'") from exc

    ae = AE(ae_title=calling_aet)
    ae.add_requested_context(Verification)
    ae.acse_timeout = timeout
    ae.dimse_timeout = timeout
    ae.network_timeout = timeout

    assoc = ae.associate(host, port, ae_title=called_aet)
    try:
        if not assoc.is_established:
            pv = ProductVersion(protocol=PROTOCOL)
            pv.extra["association"] = "rejected-or-aborted"
            return pv
        acc = assoc.acceptor
        class_uid = str(getattr(acc, "implementation_class_uid", "") or "")
        vn = getattr(acc, "implementation_version_name", None)
        if isinstance(vn, bytes):
            vn = vn.decode("ascii", errors="replace")
        return parse_implementation(class_uid, vn or "")
    finally:
        if assoc.is_established:
            assoc.release()
