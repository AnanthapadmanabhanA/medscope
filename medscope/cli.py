"""medscope command-line interface.

Read-only medical-protocol fingerprint -> CVE recon. v1 ships the FHIR module;
DICOMweb and DICOM DIMSE modules are planned (see DESIGN.md).
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .core import report
from .core.scan import scan_dicomweb, scan_fhir

BANNER = (
    "medscope {ver} — read-only medical-protocol fingerprint -> CVE recon\n"
    "Use only against systems you are authorized to test.\n"
).format(ver=__version__)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="medscope",
        description="Fingerprint a medical service and report known CVEs "
                    "(read-only).",
    )
    p.add_argument("-V", "--version", action="version",
                   version=f"medscope {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def _add_common(sp, target_help):
        sp.add_argument("targets", nargs="+", help=target_help)
        sp.add_argument("--json", action="store_true", help="JSON output")
        sp.add_argument("--insecure", action="store_true",
                        help="skip TLS certificate verification")
        sp.add_argument("--timeout", type=float, default=10.0,
                        help="per-request timeout seconds (default 10)")

    fhir = sub.add_parser("fhir", help="fingerprint a FHIR server via /metadata")
    _add_common(fhir, "FHIR base URL(s), e.g. https://host/fhir")

    dicomweb = sub.add_parser(
        "dicomweb", help="fingerprint a DICOMweb/PACS server (Orthanc /system, "
                         "Server header)")
    _add_common(dicomweb, "DICOMweb/PACS base URL(s), e.g. http://host:8042")
    return p


_SCANNERS = {"fhir": scan_fhir, "dicomweb": scan_dicomweb}


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)

    scanner = _SCANNERS.get(args.command)
    if scanner is None:
        return 1

    if not args.json:
        sys.stderr.write(BANNER + "\n")
    findings = [
        scanner(t, verify_tls=not args.insecure, timeout=args.timeout)
        for t in args.targets
    ]
    if args.json:
        print(report.to_json(findings))
    else:
        for f in findings:
            print(report.to_table(f))
            print()
    # exit code 2 if any confirmed-affected CVE was found, else 0
    return 2 if any(f.affected for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
