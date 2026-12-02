"""Version-range matching — the conservative heart of the tool.

The whole value proposition is *not* crying wolf. A medical pentest report that
flags ten CVEs the target isn't actually vulnerable to is worse than useless, so
this module only returns "affected" when it can parse both the detected version
and the advisory's version specifier and confirm membership. Anything it cannot
prove becomes "review" with an honest reason — never a silent pass or a false
positive.
"""
from __future__ import annotations

from typing import Iterable

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from .model import Advisory, CveMatch, ProductVersion


def _coerce_version(raw: str):
    """Best-effort parse into a PEP 440 Version. Returns None if impossible."""
    if not raw:
        return None
    candidate = raw.strip().lstrip("vV").strip()
    # Trim common build/qualifier tails that break strict parsing, e.g.
    # "3.4.2.RELEASE" or "1.5.8-1". Try progressively simpler forms.
    attempts = [candidate, candidate.replace("_", ".")]
    # keep only a leading dotted-numeric core if the full string won't parse
    core = []
    for ch in candidate:
        if ch.isdigit() or ch == ".":
            core.append(ch)
        else:
            break
    dotted = "".join(core).strip(".")
    if dotted:
        attempts.append(dotted)
    for a in attempts:
        try:
            return Version(a)
        except InvalidVersion:
            continue
    return None


def match_one(detected: ProductVersion, adv: Advisory) -> CveMatch:
    """Test a single advisory against a detected product/version."""
    if not detected.version:
        return CveMatch(adv, "review",
                        "product identified but no version reported — "
                        "confirm the version, then check this CVE")

    ver = _coerce_version(detected.version)

    if not adv.version_spec:
        return CveMatch(adv, "review",
                        f"no affected-version range recorded for {adv.cve} — "
                        "confirm manually against the source")

    try:
        spec = SpecifierSet(adv.version_spec)
    except InvalidSpecifier:
        return CveMatch(adv, "review",
                        f"advisory range {adv.version_spec!r} could not be "
                        "parsed — check manually")

    if ver is None:
        return CveMatch(adv, "review",
                        f"reported version {detected.version!r} is non-standard "
                        f"and could not be compared to {adv.version_spec!r} — "
                        "confirm manually")

    # prereleases are in scope: a vulnerable 1.5.0rc1 still matters
    if spec.contains(ver, prereleases=True):
        return CveMatch(adv, "affected",
                        f"version {ver} satisfies {adv.version_spec}")
    return CveMatch(adv, "not-affected",
                    f"version {ver} is outside {adv.version_spec}")


def match_all(detected: ProductVersion,
              advisories: Iterable[Advisory]) -> list:
    """Match every advisory for the detected product; most severe first."""
    from .model import SEVERITY_ORDER

    results = [match_one(detected, a) for a in advisories
               if a.product == detected.product]
    order = {"affected": 0, "review": 1, "not-affected": 2}
    results.sort(key=lambda m: (order.get(m.status, 3),
                                -SEVERITY_ORDER.get(m.advisory.severity, 0)))
    return results
