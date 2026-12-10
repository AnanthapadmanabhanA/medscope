"""medscope command-line interface.

Read-only medical-protocol fingerprint -> CVE recon across FHIR, DICOMweb,
DICOM DIMSE and HL7 v2 (see DESIGN.md).
"""
from __future__ import annotations

import argparse
import sys

from . import __version__, banner, ui
from .core import report
from .core.scan import (
    scan_dicomweb,
    scan_dimse,
    scan_fhir,
    scan_hl7v2,
    scan_hl7v2_file,
)


def _build_parser() -> argparse.ArgumentParser:
    # shared UI flags, available on every subcommand (before or after it)
    ui_parent = argparse.ArgumentParser(add_help=False)
    # default=SUPPRESS so a flag given before the subcommand isn't reset to its
    # default when the subparser (which shares this parent) parses afterwards.
    ui_parent.add_argument("--no-color", action="store_true",
                           default=argparse.SUPPRESS,
                           help="disable coloured output")
    ui_parent.add_argument("--no-banner", action="store_true",
                           default=argparse.SUPPRESS,
                           help="suppress the startup banner")
    ui_parent.add_argument("--no-posture", action="store_true",
                           default=argparse.SUPPRESS,
                           help="skip the exposure-posture checks (fingerprint only)")

    p = argparse.ArgumentParser(
        prog="medscope",
        parents=[ui_parent],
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

    fhir = sub.add_parser("fhir", parents=[ui_parent],
                          help="fingerprint a FHIR server via /metadata")
    _add_common(fhir, "FHIR base URL(s), e.g. https://host/fhir")

    dicomweb = sub.add_parser(
        "dicomweb", parents=[ui_parent],
        help="fingerprint a DICOMweb/PACS server (Orthanc /system, Server header)")
    _add_common(dicomweb, "DICOMweb/PACS base URL(s), e.g. http://host:8042")

    dimse = sub.add_parser(
        "dimse", parents=[ui_parent],
        help="fingerprint a DICOM DIMSE SCP via the A-ASSOCIATE "
             "implementation identifiers")
    dimse.add_argument("targets", nargs="+",
                       help="DICOM host(s), 'host' or 'host:port' (default port 104)")
    dimse.add_argument("--port", type=int, default=104,
                       help="default DICOM port when a target omits one (default 104)")
    dimse.add_argument("--called-aet", default="ANY-SCP",
                       help="called AE title (default ANY-SCP)")
    dimse.add_argument("--calling-aet", default="MEDSCOPE",
                       help="calling AE title (default MEDSCOPE)")
    dimse.add_argument("--json", action="store_true", help="JSON output")
    dimse.add_argument("--timeout", type=float, default=10.0,
                       help="association timeout seconds (default 10)")

    hl7 = sub.add_parser(
        "hl7", parents=[ui_parent],
        help="fingerprint an HL7 v2 interface (MLLP query, or --file a "
             "captured message)")
    hl7.add_argument("targets", nargs="*",
                     help="HL7 MLLP host(s), 'host' or 'host:port' (default 2575)")
    hl7.add_argument("--port", type=int, default=2575,
                     help="default MLLP port when a target omits one (default 2575)")
    hl7.add_argument("--file", dest="files", action="append", default=[],
                     metavar="PATH",
                     help="parse a captured HL7 message file (passive, no network); "
                          "repeatable")
    hl7.add_argument("--sending-app", default="MEDSCOPE",
                     help="sending application in the probe query (default MEDSCOPE)")
    hl7.add_argument("--json", action="store_true", help="JSON output")
    hl7.add_argument("--timeout", type=float, default=10.0,
                     help="MLLP timeout seconds (default 10)")
    return p


def _split_host_port(target: str, default_port: int):
    if ":" in target:
        host, _, port = target.rpartition(":")
        try:
            return host, int(port)
        except ValueError:
            return target, default_port
    return target, default_port


_SCANNERS = {"fhir": scan_fhir, "dicomweb": scan_dicomweb}


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)

    if not getattr(args, "no_banner", False):
        banner.show()

    posture = not getattr(args, "no_posture", False)

    if args.command == "dimse":
        findings = []
        for t in args.targets:
            host, port = _split_host_port(t, args.port)
            findings.append(scan_dimse(
                host, port, calling_aet=args.calling_aet,
                called_aet=args.called_aet, timeout=args.timeout, posture=posture))
    elif args.command == "hl7":
        findings = [scan_hl7v2_file(p) for p in args.files]
        for t in args.targets:
            host, port = _split_host_port(t, args.port)
            findings.append(scan_hl7v2(
                host, port, sending_app=args.sending_app, timeout=args.timeout,
                posture=posture))
        if not findings:
            sys.stderr.write("error: give a host:port target or --file PATH\n")
            return 1
    else:
        scanner = _SCANNERS.get(args.command)
        if scanner is None:
            return 1
        findings = [
            scanner(t, verify_tls=not args.insecure, timeout=args.timeout,
                    posture=posture)
            for t in args.targets
        ]
    if args.json:
        print(report.to_json(findings))
    else:
        color = ui.want_color(sys.stdout, force_off=getattr(args, "no_color", False))
        for f in findings:
            print(report.to_table(f, color=color))
            print()
        if len(findings) > 1:
            print(report.summary(findings, color=color))
    # exit code 2 if any confirmed-affected CVE was found, else 0
    return 2 if any(f.affected for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
