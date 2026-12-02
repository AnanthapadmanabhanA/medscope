"""Unit tests for the conservative version-range matcher."""
from __future__ import annotations

from medscope.core.match import match_all, match_one
from medscope.core.model import Advisory, ProductVersion

ADV = Advisory(
    cve="CVE-2021-32053", product="hapi-fhir",
    summary="JPA Server DoS via history requests",
    url="https://nvd.nist.gov/vuln/detail/CVE-2021-32053",
    severity="medium", version_spec="<5.4.0",
)


def _pv(version):
    return ProductVersion(protocol="fhir", product="hapi-fhir", version=version)


def test_version_in_range_is_affected():
    m = match_one(_pv("5.3.0"), ADV)
    assert m.status == "affected"


def test_fixed_version_is_not_affected():
    m = match_one(_pv("5.4.0"), ADV)
    assert m.status == "not-affected"


def test_later_version_is_not_affected():
    m = match_one(_pv("7.2.0"), ADV)
    assert m.status == "not-affected"


def test_missing_version_is_review():
    m = match_one(_pv(None), ADV)
    assert m.status == "review" and "confirm the version" in m.reason


def test_empty_spec_is_review():
    adv = Advisory(cve="CVE-X", product="hapi-fhir", summary="", url="",
                   version_spec="")
    assert match_one(_pv("1.0.0"), adv).status == "review"


def test_nonstandard_version_is_review_not_false_positive():
    # a version string we can't parse must never be asserted "affected"
    m = match_one(_pv("build-2024-05-R01"), ADV)
    assert m.status == "review"


def test_v_prefix_is_tolerated():
    assert match_one(_pv("v5.2.0"), ADV).status == "affected"


def test_release_qualifier_is_tolerated():
    # "5.3.0.RELEASE"-style tails fall back to the dotted numeric core
    assert match_one(_pv("5.3.0.RELEASE"), ADV).status == "affected"


def test_match_all_filters_by_product_and_orders_affected_first():
    other = Advisory(cve="CVE-OTHER", product="orthanc", summary="", url="",
                     version_spec="<1.0")
    results = match_all(_pv("5.3.0"), [ADV, other])
    assert len(results) == 1               # orthanc advisory filtered out
    assert results[0].status == "affected"
