"""DICOMweb / PACS fingerprinting.

Two read-only signals, strongest first:

1. **Orthanc ``GET /system``** — Orthanc's REST API returns a JSON object with
   ``Version`` (the exact server version), plus characteristic keys
   (``ApiVersion``, ``DicomAet``, ``IsHttpServerSecure``). This is a rock-solid
   fingerprint, and the very fact that ``/system`` answers *without credentials*
   is the exposure described by CVE-2025-0896.

2. **HTTP ``Server`` header** — a generic fallback for other products that leak
   a ``<product>/<version>`` banner. Note that a reverse proxy (nginx, WildFly)
   in front of the PACS commonly replaces or strips this header, so its absence
   proves nothing.

Both parsers are pure (dict / str -> ProductVersion); the network probe is a
thin, read-only wrapper kept separate so the parsers are unit-testable.
"""
from __future__ import annotations

import re

from ..core.data import load_signatures
from ..core.model import PostureNote, ProductVersion

PROTOCOL = "dicomweb"

# Keys that, taken together, make a JSON body unmistakably an Orthanc /system
# response (avoids matching some other service that merely has a "Version").
_ORTHANC_MARKERS = ("ApiVersion", "DicomAet", "IsHttpServerSecure")


def parse_orthanc_system(doc) -> ProductVersion:
    """Pure: an Orthanc ``GET /system`` JSON body -> ProductVersion."""
    pv = ProductVersion(protocol=PROTOCOL)
    if not isinstance(doc, dict):
        return pv
    if "Version" not in doc or not any(k in doc for k in _ORTHANC_MARKERS):
        return pv                      # not an Orthanc /system body

    pv.product = "orthanc"
    pv.raw_name = "Orthanc"
    version = str(doc.get("Version") or "").strip()
    if version:
        pv.version = version
        pv.raw_version = version
    if "ApiVersion" in doc:
        pv.extra["apiVersion"] = doc["ApiVersion"]
    if "IsHttpServerSecure" in doc:
        # False => HTTP auth is OFF: directly relevant to CVE-2025-0896
        pv.extra["httpServerSecure"] = doc["IsHttpServerSecure"]
    pv.confidence = "confirmed" if pv.version else "likely"
    return pv


def parse_server_header(server: str) -> ProductVersion:
    """Pure: an HTTP ``Server`` header value -> ProductVersion (generic)."""
    pv = ProductVersion(protocol=PROTOCOL, raw_name=server or "")
    if not server:
        return pv
    table = load_signatures().get(PROTOCOL, {}) or {}
    for token, product in table.items():
        m = re.search(re.escape(token) + r"/([0-9][0-9A-Za-z.\-]*)", server, re.I)
        if m:
            pv.product = product
            pv.version = m.group(1)
            pv.raw_version = m.group(1)
            pv.confidence = "confirmed"
            return pv
        if token.lower() in server.lower():
            pv.product = product
            pv.confidence = "likely"
            return pv
    pv.confidence = "unconfirmed"
    return pv


def probe(client) -> ProductVersion:
    """Thin read-only probe. ``client`` exposes ``get_json(path, headers=None)``
    returning an object with ``.status_code``, ``.json()`` and ``.headers``."""
    # 1) Orthanc /system (reliable; also the CVE-2025-0896 surface)
    try:
        r = client.get_json("/system", headers={"Accept": "application/json"})
        if getattr(r, "status_code", 0) == 200:
            try:
                doc = r.json()
            except Exception:
                doc = None
            pv = parse_orthanc_system(doc)
            if pv.identified:
                return pv
    except Exception:
        # /system unreachable for a non-fatal reason; try the generic path.
        pass

    # 2) generic Server-header fingerprint on the base path
    r = client.get_json("/", headers={})
    server = ""
    try:
        server = r.headers.get("server", "") or r.headers.get("Server", "")
    except Exception:
        server = ""
    pv = parse_server_header(server)
    pv.extra.setdefault("status", getattr(r, "status_code", None))
    return pv


# ----------------------------- exposure posture -----------------------------

def posture_from_system(doc) -> list:
    """Pure: assess an Orthanc /system body for the auth posture. No network."""
    notes = []
    if not isinstance(doc, dict) or "IsHttpServerSecure" not in doc:
        return notes
    secure = doc.get("IsHttpServerSecure")
    if secure is False:
        notes.append(PostureNote(
            "http-insecure", "exposed", "high",
            "Orthanc HTTP authentication is disabled (IsHttpServerSecure=false) — "
            "the REST API and stored imaging are reachable without credentials"))
    elif secure is True:
        notes.append(PostureNote("http-insecure", "protected", "info",
                                 "Orthanc reports HTTP authentication enabled"))
    return notes


def probe_unauth_qido(client) -> list:
    """Active: is QIDO /studies reachable unauthenticated? Reports reachability and
    a study *count* only — patient identifiers are never read out."""
    for path in ("/studies?limit=1", "/dicom-web/studies?limit=1"):
        try:
            resp = client.get_json(path, headers={"Accept": "application/dicom+json"})
        except Exception:
            continue
        status = getattr(resp, "status_code", 0)
        if status in (401, 403):
            return [PostureNote("unauth-qido", "protected", "info",
                                f"QIDO {path.split('?')[0]} requires authentication "
                                f"(HTTP {status})")]
        if status == 200:
            n = None
            try:
                body = resp.json()
                if isinstance(body, list):
                    n = len(body)
            except Exception:
                pass
            detail = (f"unauthenticated QIDO {path.split('?')[0]} is reachable"
                      + (f" ({n} study record(s) returned)" if n is not None else ""))
            return [PostureNote("unauth-qido", "exposed", "high", detail)]
    return []
