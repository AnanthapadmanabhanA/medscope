"""Integration-ish tests that exercise the real data files + orchestration,
still without any network."""
from __future__ import annotations

from medscope.core import data
from medscope.core.scan import build_finding
from medscope.fingerprint.fhir import parse_capability_statement


def test_advisories_file_loads_and_is_wellformed():
    advs = data.load_advisories()
    assert advs, "expected at least one seeded advisory"
    for a in advs:
        assert a.cve and a.product and a.url, "every advisory needs id/product/url"


def test_hapi_vulnerable_version_flows_end_to_end():
    doc = {"resourceType": "CapabilityStatement", "fhirVersion": "4.0.1",
           "software": {"name": "HAPI FHIR", "version": "5.3.0"}}
    fp = parse_capability_statement(doc)
    finding = build_finding("https://example/fhir", fp)
    assert finding.fingerprint.product == "hapi-fhir"
    affected = finding.affected
    assert any(m.advisory.cve == "CVE-2021-32053" for m in affected)


def test_hapi_patched_version_has_no_affected():
    doc = {"software": {"name": "HAPI FHIR", "version": "6.0.0"}}
    fp = parse_capability_statement(doc)
    finding = build_finding("https://example/fhir", fp)
    assert finding.affected == []


def test_identified_product_without_advisories_is_honest():
    # firely-server is in signatures but has no advisory entry -> no matches,
    # not a crash and not a false positive
    doc = {"software": {"name": "Firely Server", "version": "4.9.0"}}
    fp = parse_capability_statement(doc)
    finding = build_finding("https://example/fhir", fp)
    assert finding.fingerprint.product == "firely-server"
    assert finding.matches == []
