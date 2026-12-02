"""FHIR server fingerprinting via the CapabilityStatement.

Every conformant FHIR server exposes ``GET [base]/metadata`` returning a
CapabilityStatement resource (FHIR R4 and later). Its ``software.name`` and
``software.version`` fields are *the* standard place a server advertises what it
is and which build it runs — exactly the recon signal we want.

The parser is pure (JSON dict -> ProductVersion); the network probe is a thin,
read-only GET kept separate so the parser is testable without a server.
"""
from __future__ import annotations

import re
from typing import Optional

from ..core.data import load_signatures
from ..core.model import ProductVersion

PROTOCOL = "fhir"

# Accept header that asks for JSON across FHIR versions.
_ACCEPT = "application/fhir+json, application/json;q=0.9, */*;q=0.1"


def _normalize_product(software_name: str) -> Optional[str]:
    """Map a reported software.name to a normalized product key via signatures."""
    if not software_name:
        return None
    table = load_signatures().get(PROTOCOL, {}) or {}
    name_l = software_name.lower()
    for pattern, product in table.items():
        # signatures are case-insensitive substring/regex matches
        if pattern.lower() in name_l or re.search(pattern, software_name, re.I):
            return product
    return None


def parse_capability_statement(doc: dict) -> ProductVersion:
    """Pure: CapabilityStatement JSON -> ProductVersion. No network."""
    pv = ProductVersion(protocol=PROTOCOL)
    if not isinstance(doc, dict):
        return pv

    # Confirm this really looks like a CapabilityStatement (or legacy Conformance)
    rtype = doc.get("resourceType", "")
    software = doc.get("software") or {}
    name = (software.get("name") or "").strip()
    version = (software.get("version") or "").strip()
    fhir_version = (doc.get("fhirVersion") or "").strip()

    pv.raw_name = name
    pv.raw_version = version
    if fhir_version:
        pv.extra["fhirVersion"] = fhir_version
    if rtype:
        pv.extra["resourceType"] = rtype

    pv.product = _normalize_product(name)
    if version:
        pv.version = version

    if pv.product and pv.version:
        pv.confidence = "confirmed"
    elif pv.product:
        pv.confidence = "likely"          # product known, version missing
    elif name:
        pv.confidence = "unconfirmed"     # software.name present but unrecognized
    else:
        pv.confidence = "unknown"
    return pv


def probe(client, base_path: str = "/metadata") -> ProductVersion:
    """Thin read-only network probe. ``client`` is any object exposing a
    ``get_json(path, headers=None)`` method returning an object with
    ``.status_code`` and ``.json()``. Kept minimal so tests can inject a fake.
    """
    resp = client.get_json(base_path, headers={"Accept": _ACCEPT})
    if getattr(resp, "status_code", 0) != 200:
        pv = ProductVersion(protocol=PROTOCOL)
        pv.extra["status"] = resp.status_code
        return pv
    try:
        doc = resp.json()
    except Exception:
        return ProductVersion(protocol=PROTOCOL)
    return parse_capability_statement(doc)
