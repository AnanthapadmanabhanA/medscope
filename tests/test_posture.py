"""Tests for the exposure-posture layer: pure parsers + active probes (fakes)."""
from __future__ import annotations

from medscope.fingerprint import dicomweb, dimse, fhir, hl7v2


class _Resp:
    def __init__(self, status, body=None, headers=None):
        self.status_code = status
        self._body = body
        self.headers = headers or {}

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class _RouteClient:
    """Fake client: first path-substring match wins."""
    def __init__(self, routes):
        self.routes = routes

    def get_json(self, path, headers=None):
        for key, resp in self.routes.items():
            if key in path:
                return resp
        return _Resp(404)


# --- FHIR capability security (pure) ---

def test_fhir_security_declared_is_protected():
    doc = {"rest": [{"security": {"service": [
        {"coding": [{"code": "SMART-on-FHIR"}]}]}}]}
    notes = fhir.posture_from_capability(doc)
    n = [p for p in notes if p.check == "auth-declared"][0]
    assert n.status == "protected" and "SMART-on-FHIR" in n.detail


def test_fhir_no_security_is_unknown_low():
    notes = fhir.posture_from_capability({"rest": [{"mode": "server"}]})
    n = [p for p in notes if p.check == "auth-declared"][0]
    assert n.status == "unknown" and n.severity == "low"


def test_fhir_cors_flagged():
    doc = {"rest": [{"security": {"cors": True}}]}
    checks = {p.check for p in fhir.posture_from_capability(doc)}
    assert "cors" in checks


# --- FHIR active probes (fakes) ---

def test_fhir_unauth_query_exposed_with_count_only():
    c = _RouteClient({"/Patient": _Resp(200, {"resourceType": "Bundle",
                                              "total": 1234})})
    notes = fhir.probe_unauth_query(c)
    assert notes and notes[0].status == "exposed" and notes[0].severity == "high"
    assert "1234" in notes[0].detail


def test_fhir_unauth_query_protected_on_401():
    notes = fhir.probe_unauth_query(_RouteClient({"/Patient": _Resp(401)}))
    assert notes and notes[0].status == "protected"


def test_fhir_smart_config_protected():
    c = _RouteClient({"/.well-known/smart-configuration":
                      _Resp(200, {"token_endpoint": "https://x/token"})})
    notes = fhir.probe_smart_config(c)
    assert notes and notes[0].status == "protected"


# --- DICOMweb posture ---

def test_dicomweb_insecure_is_exposed():
    notes = dicomweb.posture_from_system({"IsHttpServerSecure": False})
    assert notes[0].status == "exposed" and notes[0].severity == "high"


def test_dicomweb_secure_is_protected():
    notes = dicomweb.posture_from_system({"IsHttpServerSecure": True})
    assert notes[0].status == "protected"


def test_dicomweb_unauth_qido_exposed():
    c = _RouteClient({"/studies": _Resp(200, [{"0020000D": {}}])})
    notes = dicomweb.probe_unauth_qido(c)
    assert notes and notes[0].status == "exposed"
    assert "1 study record" in notes[0].detail


def test_dicomweb_unauth_qido_protected():
    c = _RouteClient({"/studies": _Resp(403)})
    notes = dicomweb.probe_unauth_qido(c)
    assert notes and notes[0].status == "protected"


# --- DIMSE capability posture (pure) ---

_STORAGE = "1.2.840.10008.5.1.4.1.1.2"
_FIND = "1.2.840.10008.5.1.4.1.2.2.1"
_MOVE = "1.2.840.10008.5.1.4.1.2.2.2"
_ECHO = "1.2.840.10008.1.1"


def test_dimse_storage_flags_cstore():
    notes = dimse.posture_from_contexts([_ECHO, _STORAGE])
    checks = {p.check for p in notes}
    assert "capabilities" in checks and "accepts-cstore" in checks
    cap = [p for p in notes if p.check == "capabilities"][0]
    assert "C-STORE" in cap.detail


def test_dimse_query_retrieve_flags_qr():
    notes = dimse.posture_from_contexts([_FIND, _MOVE])
    assert any(p.check == "accepts-qr" for p in notes)


def test_dimse_echo_only_has_no_exposed():
    notes = dimse.posture_from_contexts([_ECHO])
    assert all(p.status != "exposed" for p in notes)


# --- HL7 posture (pure) ---

def test_hl7_responded_is_exposed():
    notes = hl7v2.posture_responded(True)
    assert notes and notes[0].status == "exposed"


def test_hl7_no_reply_no_note():
    assert hl7v2.posture_responded(False) == []


# --- report integration ---

def test_report_renders_and_omits_posture():
    from medscope.core import report
    from medscope.core.model import Finding, PostureNote, ProductVersion
    fp = ProductVersion(protocol="fhir", product="hapi-fhir", version="5.3.0",
                        confidence="confirmed", raw_name="HAPI FHIR")
    f = Finding(target="http://h/fhir", reachable=True, fingerprint=fp,
                posture=[PostureNote("unauth-query", "exposed", "high",
                                     "unauthenticated query succeeded")])
    table = report.to_table(f, color=False)
    assert "Posture" in table and "EXPOSED HIGH" in table
    assert report.to_dict(f)["posture"][0]["check"] == "unauth-query"
    # a finding with no posture notes shows no Posture section
    f2 = Finding(target="x", reachable=True, fingerprint=fp)
    assert "Posture" not in report.to_table(f2, color=False)
    assert f.exposed and not f2.exposed
