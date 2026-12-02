"""Load the signature and advisory data files.

Signatures map an observed fingerprint string to a normalized product key.
Advisories map a product key to a list of verified CVEs. Both live in YAML under
``medscope/data`` so that adding coverage is a data edit, not a code change.
"""
from __future__ import annotations

import functools
import os

import yaml

from .model import Advisory

_DATA_DIR = os.path.join(os.path.dirname(__file__), os.pardir, "data")


def _load_yaml(name: str):
    path = os.path.join(_DATA_DIR, name)
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


@functools.lru_cache(maxsize=None)
def load_signatures() -> dict:
    """Return the raw signatures mapping, keyed by protocol."""
    return _load_yaml("signatures.yaml")


@functools.lru_cache(maxsize=None)
def load_advisories() -> list:
    """Return all advisories as a flat list of Advisory objects."""
    raw = _load_yaml("advisories.yaml")
    out = []
    for product, entries in (raw or {}).items():
        for e in entries or []:
            out.append(Advisory(
                cve=e["cve"],
                product=product,
                summary=e.get("summary", ""),
                url=e.get("url", ""),
                severity=(e.get("severity") or "").lower(),
                version_spec=e.get("version_spec", "") or "",
            ))
    return out


def advisories_for(product: str) -> list:
    return [a for a in load_advisories() if a.product == product]
