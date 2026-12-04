"""Unit tests for the pure HL7 v2 fingerprint parser and MLLP framing (no network)."""
from __future__ import annotations

from medscope.core.scan import build_finding
from medscope.fingerprint.hl7v2 import fingerprint_message
from medscope.hl7.mllp import deframe, frame, query_message

MSH = "MSH|^~\\&|{app}|LAB|MEDSCOPE|MEDSCOPE|20000101000000||ACK^Q11^ACK|1|P|2.5.1"


def _msg(app="MirthConnect", sft=None, extra_segs=()):
    lines = [MSH.format(app=app)]
    if sft is not None:
        lines.append(sft)
    lines.extend(extra_segs)
    lines.append("MSA|AA|MEDSCOPE1")
    return "\r".join(lines) + "\r"


def test_sft_gives_product_and_version_confirmed():
    m = _msg(sft="SFT|NextGen Healthcare|4.4.0|Mirth Connect|build-1")
    pv = fingerprint_message(m)
    assert pv.product == "mirth-connect" and pv.version == "4.4.0"
    assert pv.confidence == "confirmed"
    assert pv.extra["hl7Version"] == "2.5.1"
    assert pv.extra["sftProduct"] == "Mirth Connect"


def test_msh3_only_is_likely_without_version():
    # no SFT; MSH-3 "MirthConnect" hints the product but gives no version
    pv = fingerprint_message(_msg(app="MirthConnect"))
    assert pv.product == "mirth-connect" and pv.version is None
    assert pv.confidence == "likely"


def test_msh_field_indexing_is_correct():
    # MSH-3 sending app and MSH-12 version must be read from the right positions
    pv = fingerprint_message(_msg(app="Rhapsody"))
    assert pv.extra["sendingApp"] == "Rhapsody"
    assert pv.extra["hl7Version"] == "2.5.1"
    assert pv.product == "rhapsody"


def test_unknown_app_no_sft_is_unconfirmed():
    pv = fingerprint_message(_msg(app="AcmeCustomEngine"))
    assert pv.product is None and pv.confidence == "unconfirmed"


def test_empty_and_garbage_are_safe():
    assert fingerprint_message("").confidence == "unknown"
    assert fingerprint_message("not an hl7 message").product is None


def test_lf_separated_message_is_tolerated():
    m = _msg(sft="SFT|NextGen Healthcare|4.4.0|Mirth Connect").replace("\r", "\n")
    pv = fingerprint_message(m)
    assert pv.product == "mirth-connect" and pv.version == "4.4.0"


# --- end to end: SFT version -> advisory match (no network) ---

def test_vulnerable_mirth_flags_cve():
    m = _msg(sft="SFT|NextGen Healthcare|4.4.0|Mirth Connect")
    finding = build_finding("pacs:2575", fingerprint_message(m))
    assert any(x.advisory.cve == "CVE-2023-43208" for x in finding.affected)


def test_patched_mirth_has_no_affected():
    m = _msg(sft="SFT|NextGen Healthcare|4.4.1|Mirth Connect")
    finding = build_finding("pacs:2575", fingerprint_message(m))
    assert finding.affected == []


def test_mirth_without_version_is_review_not_affected():
    # MSH-3 only -> product known, no version -> must be review, never asserted
    finding = build_finding("pacs:2575", fingerprint_message(_msg(app="Mirth")))
    assert finding.affected == []
    assert any(x.status == "review" for x in finding.matches)


# --- MLLP framing ---

def test_mllp_frame_roundtrip():
    msg = query_message()
    assert deframe(frame(msg)) == msg.strip()


def test_query_message_is_readonly_qbp():
    q = query_message()
    assert "QBP^Q11" in q and "MEDSCOPE" in q
    # must never be a clinical create/update message
    for danger in ("ADT^", "ORM^", "ORU^", "OML^"):
        assert danger not in q
