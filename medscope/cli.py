"""medscope command-line interface.

Read-only medical-protocol fingerprint -> CVE recon. v1 ships the FHIR module;
DICOMweb and DICOM DIMSE modules are planned (see DESIGN.md).
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .core import report
from .core.scan import scan_fhir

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

    fhir = sub.add_parser("fhir", help="fingerprint a FHIR server via /metadata")
    fhir.add_argument("targets", nargs="+",
                      help="FHIR base URL(s), e.g. https://host/fhir")
    fhir.add_argument("--json", action="store_true", help="JSON output")
    fhir.add_argument("--insecure", action="store_true",
                      help="skip TLS certificate verification")
    fhir.add_argument("--timeout", type=float, default=10.0,
                      help="per-request timeout seconds (default 10)")
    return p


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "fhir":
        if not args.json:
            sys.stderr.write(BANNER + "\n")
        findings = [
            scan_fhir(t, verify_tls=not args.insecure, timeout=args.timeout)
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

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
