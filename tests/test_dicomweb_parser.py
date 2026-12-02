"""Unit tests for the DICOMweb fingerprint parsers and probe (no network)."""
from __future__ import annotations

from medscope.core.scan import build_finding
from medscope.fingerprint.dicomweb import (
    parse_orthanc_system,
    parse_server_header,
    probe,
)


def _system(version="1.5.7", secure=False):
    return {"ApiVersion": 23, "Version": version, "DatabaseVersion": 6,
            "Name": "LAB", "DicomAet": "ORTHANC", "IsHttpServerSecure": secure}


# --- parse_orthanc_system ---

def test_orthanc_system_confirmed():
    pv = parse_orthanc_system(_system("1.5.7"))
    assert pv.product == "orthanc" and pv.version == "1.5.7"
    assert pv.confidence == "confirmed"
    assert pv.extra["httpServerSecure"] is False


def test_non_orthanc_json_with_version_is_not_matched():
    # a body that merely has "Version" but lacks Orthanc markers must NOT match
    pv = parse_orthanc_system({"Version": "9.9", "resourceType": "Whatever"})
    assert pv.product is None


def test_orthanc_system_non_dict_is_safe():
    assert parse_orthanc_system(None).product is None
    assert parse_orthanc_system("nope").product is None


# --- parse_server_header ---

def test_server_header_with_version_confirmed():
    pv = parse_server_header("Orthanc/1.12.1")
    assert pv.product == "orthanc" and pv.version == "1.12.1"
    assert pv.confidence == "confirmed"


def test_server_header_token_only_is_likely():
    pv = parse_server_header("Orthanc")
    assert pv.product == "orthanc" and pv.version is None
    assert pv.confidence == "likely"


def test_server_header_nginx_is_unidentified():
    pv = parse_server_header("nginx/1.24.0")
    assert pv.product is None and pv.confidence == "unconfirmed"


def test_empty_server_header_is_unknown():
    pv = parse_server_header("")
    assert pv.product is None and pv.confidence == "unknown"


# --- probe() with fake clients ---

class _Resp:
    def __init__(self, status_code, body=None, headers=None):
        self.status_code = status_code
        self._body = body
        self.headers = headers or {}

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class _OrthancClient:
    def get_json(self, path, headers=None):
        if path == "/system":
            return _Resp(200, _system("1.5.7"))
        return _Resp(200, headers={})


class _SecuredClient:
    """/system is 401 (auth on); only a proxy Server banner leaks on /."""
    def get_json(self, path, headers=None):
        if path == "/system":
            return _Resp(401, headers={"Server": "nginx/1.24.0"})
        return _Resp(200, headers={"Server": "nginx/1.24.0"})


def test_probe_identifies_orthanc_via_system():
    pv = probe(_OrthancClient())
    assert pv.product == "orthanc" and pv.version == "1.5.7"


def test_probe_secured_falls_back_and_is_unidentified():
    pv = probe(_SecuredClient())
    assert pv.product is None            # nginx banner, no product leak


# --- end to end (parser -> advisory match), no network ---

def test_vulnerable_orthanc_flags_cve():
    fp = parse_orthanc_system(_system("1.5.7"))
    finding = build_finding("http://lab:8042", fp)
    assert any(m.advisory.cve == "CVE-2025-0896" for m in finding.affected)


def test_patched_orthanc_has_no_affected():
    fp = parse_orthanc_system(_system("1.5.8"))
    finding = build_finding("http://lab:8042", fp)
    assert finding.affected == []
