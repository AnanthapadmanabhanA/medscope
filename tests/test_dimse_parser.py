"""Unit tests for the pure DIMSE implementation-identifier parser (no network)."""
from __future__ import annotations

from medscope.core.scan import build_finding
from medscope.fingerprint.dimse import parse_implementation

DCMTK_UID = "1.2.276.0.7230010.3.0.3.6.9"
DCM4CHE_UID = "1.2.40.0.13.1.3"
PYNETDICOM_UID = "1.2.826.0.1.3680043.9.3811.3.0.4"
PYDICOM_UID = "1.2.826.0.1.3680043.8.498.1"


def test_dcmtk_uid_and_name():
    pv = parse_implementation(DCMTK_UID, "OFFIS_DCMTK_369")
    assert pv.product == "dcmtk" and pv.version == "3.6.9"
    assert pv.confidence == "confirmed"
    assert pv.extra["implementationClassUid"] == DCMTK_UID


def test_dcm4che_name_version():
    pv = parse_implementation(DCM4CHE_UID, "dcm4che-5.31.0")
    assert pv.product == "dcm4che" and pv.version == "5.31.0"


def test_pynetdicom_name_version():
    pv = parse_implementation(PYNETDICOM_UID, "PYNETDICOM_304")
    assert pv.product == "pynetdicom" and pv.version == "3.0.4"


def test_pydicom_identified_without_version_is_likely():
    pv = parse_implementation(PYDICOM_UID, "")
    assert pv.product == "pydicom" and pv.version is None
    assert pv.confidence == "likely"


def test_name_fallback_when_uid_unknown():
    # unrecognized UID but a telltale version name still identifies the toolkit
    pv = parse_implementation("1.2.3.4.5", "OFFIS_DCMTK_362")
    assert pv.product == "dcmtk" and pv.version == "3.6.2"


def test_unparseable_dcmtk_name_is_likely_not_wrong():
    pv = parse_implementation(DCMTK_UID, "OFFIS_DCMTK_DEVEL")
    assert pv.product == "dcmtk" and pv.version is None
    assert pv.confidence == "likely"


def test_unknown_everything_is_unknown():
    pv = parse_implementation("", "")
    assert pv.product is None and pv.confidence == "unknown"


def test_unknown_but_present_is_unconfirmed():
    pv = parse_implementation("1.2.3.4.5", "SomeCustomSCP")
    assert pv.product is None and pv.confidence == "unconfirmed"


# --- end to end: DCMTK version -> advisory matches (no network) ---

def test_dcmtk_368_flags_both_cves():
    fp = parse_implementation(DCMTK_UID, "OFFIS_DCMTK_368")
    assert fp.version == "3.6.8"
    cves = {m.advisory.cve for m in build_finding("pacs:104", fp).affected}
    assert cves == {"CVE-2024-27628", "CVE-2024-34509"}


def test_dcmtk_367_flags_only_dos():
    fp = parse_implementation(DCMTK_UID, "OFFIS_DCMTK_367")
    cves = {m.advisory.cve for m in build_finding("pacs:104", fp).affected}
    assert cves == {"CVE-2024-34509"}       # <3.6.9 yes; ==3.6.8 no


def test_dcmtk_369_is_clean():
    fp = parse_implementation(DCMTK_UID, "OFFIS_DCMTK_369")
    assert build_finding("pacs:104", fp).affected == []
