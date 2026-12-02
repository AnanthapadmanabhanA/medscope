"""medscope — read-only medical-protocol fingerprint → CVE recon.

Point it at a medical service; it identifies the product and version and
reports *verified* known CVEs for that product/version. Read-only by design:
it never writes, stores, or exploits.

Sibling to wadoscope (the DICOMweb offensive tool); this is the cross-protocol
recon/fingerprint tool.
"""
from .version import __version__

__all__ = ["__version__"]
