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
from ..core.model import PostureNote, ProductVersion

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


def fetch_capability(client, base_path: str = "/metadata"):
    """Fetch /metadata once; return (status_code, CapabilityStatement dict|None)."""
    resp = client.get_json(base_path, headers={"Accept": _ACCEPT})
    status = getattr(resp, "status_code", 0)
    if status != 200:
        return status, None
    try:
        return status, resp.json()
    except Exception:
        return status, None


def probe(client, base_path: str = "/metadata") -> ProductVersion:
    """Thin read-only network probe. ``client`` is any object exposing a
    ``get_json(path, headers=None)`` method returning an object with
    ``.status_code`` and ``.json()``. Kept minimal so tests can inject a fake.
    """
    status, doc = fetch_capability(client, base_path)
    if doc is None:
        pv = ProductVersion(protocol=PROTOCOL)
        pv.extra["status"] = status
        return pv
    return parse_capability_statement(doc)


# ----------------------------- exposure posture -----------------------------

_AUTH_HINTS = ("smart", "oauth", "basic", "certificate", "ntlm", "kerberos",
               "openid", "bearer")


def posture_from_capability(doc: dict) -> list:
    """Pure: assess the CapabilityStatement's declared security. No network."""
    notes = []
    if not isinstance(doc, dict):
        return notes
    rests = doc.get("rest") or []
    services, cors = [], False
    has_security_block = False
    for rest in rests:
        sec = (rest or {}).get("security") or {}
        if sec:
            has_security_block = True
        if sec.get("cors"):
            cors = True
        for svc in sec.get("service") or []:
            for coding in (svc.get("coding") or []):
                label = (coding.get("code") or coding.get("display") or "").strip()
                if label:
                    services.append(label)
            if svc.get("text"):
                services.append(svc["text"].strip())

    if services:
        uniq = ", ".join(sorted(set(services)))
        notes.append(PostureNote("auth-declared", "protected", "info",
                                 f"CapabilityStatement declares security: {uniq}"))
    elif has_security_block:
        notes.append(PostureNote("auth-declared", "info", "info",
                                 "a security block is present but names no service"))
    else:
        notes.append(PostureNote(
            "auth-declared", "unknown", "low",
            "no security declared in the CapabilityStatement — auth may be absent; "
            "confirm with an unauthenticated request"))
    if cors:
        notes.append(PostureNote("cors", "info", "info",
                                 "CORS is enabled (review allowed origins)"))
    return notes


def probe_unauth_query(client) -> list:
    """Active: does an unauthenticated Patient *count* query succeed? Count only —
    uses _summary=count so no records (no PHI) are retrieved."""
    try:
        resp = client.get_json("/Patient?_summary=count",
                               headers={"Accept": _ACCEPT})
    except Exception:
        return []
    status = getattr(resp, "status_code", 0)
    if status in (401, 403):
        return [PostureNote("unauth-query", "protected", "info",
                            f"Patient query requires authentication (HTTP {status})")]
    if status == 200:
        total = None
        try:
            body = resp.json()
            if isinstance(body, dict) and body.get("resourceType") == "Bundle":
                total = body.get("total")
        except Exception:
            body = None
        detail = ("unauthenticated Patient query succeeded"
                  + (f" (Patient total={total})" if total is not None else ""))
        return [PostureNote("unauth-query", "exposed", "high", detail)]
    return []


def probe_smart_config(client) -> list:
    """Active: is a SMART-on-FHIR configuration advertised? Presence implies OAuth."""
    try:
        resp = client.get_json("/.well-known/smart-configuration",
                               headers={"Accept": "application/json"})
    except Exception:
        return []
    if getattr(resp, "status_code", 0) != 200:
        return []
    try:
        cfg = resp.json()
    except Exception:
        return []
    if isinstance(cfg, dict) and cfg.get("token_endpoint"):
        return [PostureNote("smart-config", "protected", "info",
                            "SMART-on-FHIR configuration present (OAuth token "
                            "endpoint advertised)")]
    return []
