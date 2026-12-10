"""Core data model, shared across all fingerprint modules.

Everything here is a plain dataclass with no network or I/O, so it is trivially
testable and reusable by every protocol module.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


# Confidence in a fingerprint. We are deliberately conservative: a version is
# "confirmed" only when the service reported it explicitly in a standard field.
CONFIDENCE = ("confirmed", "likely", "unconfirmed", "unknown")

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "": 0}


@dataclass
class ProductVersion:
    """What we think a service is running.

    ``product`` is the normalized product key used to look up advisories
    (e.g. "hapi-fhir", "orthanc"). ``raw_name`` / ``raw_version`` keep whatever
    the service actually reported, so the output can show evidence, not just a
    verdict.
    """

    protocol: str = ""
    product: Optional[str] = None
    version: Optional[str] = None
    confidence: str = "unknown"
    raw_name: str = ""
    raw_version: str = ""
    extra: dict = field(default_factory=dict)   # e.g. {"fhirVersion": "4.0.1"}

    @property
    def identified(self) -> bool:
        return self.product is not None


@dataclass
class Advisory:
    """A single known vulnerability for a product, from a primary source.

    ``version_spec`` is a PEP 440 / semver-style specifier (e.g. "<1.5.8",
    ">=3.4,<3.4.2"). Empty means "applies to the product generally / range
    unspecified" — which the matcher reports as needs-review rather than a
    positive match.
    """

    cve: str                      # CVE or GHSA id
    product: str
    summary: str
    url: str                      # primary source (NVD, vendor advisory, CISA, GHSA)
    severity: str = ""            # critical/high/medium/low/info (as published)
    version_spec: str = ""        # PEP 440 specifier set; "" = unspecified


@dataclass
class CveMatch:
    """Result of testing one advisory against a detected version."""

    advisory: Advisory
    status: str                   # "affected" | "not-affected" | "review"
    reason: str = ""


@dataclass
class PostureNote:
    """A read-only exposure / configuration observation about a service.

    Separate from a CVE: a CVE is "this known vulnerability applies to this
    version"; a posture note is "this service is reachable/misconfigured in a way
    that matters", e.g. an unauthenticated query succeeded or a DICOM node accepts
    C-STORE. Never carries PHI — only reachability, counts and config flags.
    """

    check: str          # short id, e.g. "unauth-query", "promiscuous-aet"
    status: str         # "exposed" | "protected" | "info" | "unknown"
    severity: str       # critical/high/medium/low/info
    detail: str


@dataclass
class Finding:
    """The full result for one target."""

    target: str
    reachable: bool = False
    detail: str = ""
    fingerprint: Optional[ProductVersion] = None
    matches: list = field(default_factory=list)    # list[CveMatch]
    posture: list = field(default_factory=list)    # list[PostureNote]

    @property
    def affected(self) -> list:
        return [m for m in self.matches if m.status == "affected"]

    @property
    def review(self) -> list:
        return [m for m in self.matches if m.status == "review"]

    @property
    def exposed(self) -> list:
        return [p for p in self.posture if p.status == "exposed"]
