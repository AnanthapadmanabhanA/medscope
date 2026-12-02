"""Unit tests for the pure FHIR CapabilityStatement parser (no network)."""
from __future__ import annotations

from medscope.fingerprint.fhir import parse_capability_statement, probe


def _cap(name=None, version=None, fhir_version="4.0.1"):
    doc = {"resourceType": "CapabilityStatement", "fhirVersion": fhir_version}
    sw = {}
    if name is not None:
        sw["name"] = name
    if version is not None:
        sw["version"] = version
    if sw:
        doc["software"] = sw
    return doc


def test_hapi_with_version_is_confirmed():
    pv = parse_capability_statement(_cap("HAPI FHIR Server", "5.3.0"))
    assert pv.product == "hapi-fhir"
    assert pv.version == "5.3.0"
    assert pv.confidence == "confirmed"
    assert pv.extra["fhirVersion"] == "4.0.1"


def test_hapi_without_version_is_likely():
    pv = parse_capability_statement(_cap("HAPI FHIR", None))
    assert pv.product == "hapi-fhir"
    assert pv.version is None
    assert pv.confidence == "likely"


def test_unrecognized_name_is_unconfirmed():
    pv = parse_capability_statement(_cap("TotallyCustomServer", "1.0"))
    assert pv.product is None
    assert pv.raw_name == "TotallyCustomServer"
    assert pv.confidence == "unconfirmed"


def test_no_software_block_is_unknown():
    pv = parse_capability_statement(_cap(None, None))
    assert pv.product is None
    assert pv.confidence == "unknown"


def test_smile_cdr_maps_to_its_own_key():
    pv = parse_capability_statement(_cap("Smile CDR", "2024.05.R01"))
    assert pv.product == "smile-cdr"


def test_vonk_alias_maps_to_firely():
    pv = parse_capability_statement(_cap("Vonk", "4.9.0"))
    assert pv.product == "firely-server"


def test_non_dict_input_is_safe():
    assert parse_capability_statement(None).product is None
    assert parse_capability_statement([1, 2, 3]).product is None


# --- probe() with a fake client, still no real network ---

class _Resp:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self._body = body

    def json(self):
        return self._body


class _Client:
    def __init__(self, status_code, body):
        self._resp = _Resp(status_code, body)

    def get_json(self, path, headers=None):
        assert path == "/metadata"
        return self._resp


def test_probe_200_parses():
    pv = probe(_Client(200, _cap("HAPI FHIR", "5.3.0")))
    assert pv.product == "hapi-fhir" and pv.version == "5.3.0"


def test_probe_non_200_records_status():
    pv = probe(_Client(404, {}))
    assert pv.product is None
    assert pv.extra["status"] == 404
