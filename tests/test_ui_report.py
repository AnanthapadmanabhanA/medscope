"""Tests for the terminal-UI layer: colour detection, coloured rendering, banner."""
from __future__ import annotations

import io

from medscope import banner, ui
from medscope.core import report
from medscope.core.model import Advisory, CveMatch, Finding, ProductVersion


class _Stream:
    def __init__(self, tty):
        self._tty = tty

    def isatty(self):
        return self._tty


def test_want_color_off_when_no_color_env(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert ui.want_color(_Stream(True)) is False


def test_want_color_off_when_not_a_tty(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("MEDSCOPE_NO_COLOR", raising=False)
    assert ui.want_color(_Stream(False)) is False


def test_want_color_force_off(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert ui.want_color(_Stream(True), force_off=True) is False


def _finding():
    fp = ProductVersion(protocol="fhir", product="hapi-fhir", version="5.3.0",
                        confidence="confirmed", raw_name="HAPI FHIR")
    adv = Advisory(cve="CVE-2021-32053", product="hapi-fhir", summary="x",
                   url="https://example/x", severity="medium", version_spec="<5.4.0")
    f = Finding(target="http://h/fhir", reachable=True, fingerprint=fp)
    f.matches = [CveMatch(adv, "affected", "version 5.3.0 satisfies <5.4.0")]
    return f


def test_plain_table_has_no_ansi():
    t = report.to_table(_finding(), color=False)
    assert "\x1b[" not in t
    assert "AFFECTED" in t and "CVE-2021-32053" in t


def test_coloured_table_has_ansi():
    t = report.to_table(_finding(), color=True)
    assert "\x1b[" in t
    # plain text content is still present alongside the escapes
    assert "CVE-2021-32053" in t


def test_summary_counts_plain():
    s = report.summary([_finding()], color=False)
    assert "1 target" in s and "1 affected" in s
    assert "\x1b[" not in s


def test_banner_non_tty_prints_one_line_and_never_crashes():
    buf = io.StringIO()            # StringIO.isatty() is False -> compact branch
    banner.show(stream=buf)
    out = buf.getvalue()
    assert "medscope" in out
    assert "\x1b[" not in out      # no colour when not a TTY
