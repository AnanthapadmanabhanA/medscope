"""Zero-dependency mock HL7 v2 MLLP listener for demoing medscope locally.

Accepts an MLLP-framed message and replies with an ACK that advertises software
identity. Choose it with MEDSCOPE_MOCK:
  "mirth-vuln"    -> SFT: Mirth Connect 4.4.0  (matches CVE-2023-43208)
  "mirth-patched" -> SFT: Mirth Connect 4.5.0  (clean)
  "no-sft"        -> no SFT segment; only MSH-3 names the app (weak signal)

    python3 lab/mock_hl7_mllp.py 2575

No real PHI; the ACK carries only synthetic identity fields.
"""
from __future__ import annotations

import os
import socketserver
import sys

VT, FS, CR = b"\x0b", b"\x1c", b"\x0d"


def _ack(profile: str) -> str:
    product, version, with_sft = {
        "mirth-vuln": ("Mirth Connect", "4.4.0", True),
        "mirth-patched": ("Mirth Connect", "4.5.0", True),
        "no-sft": ("MIRTHCONNECT", "", False),
    }.get(profile, ("Mirth Connect", "4.4.0", True))

    app = product.replace(" ", "")
    msh = ("MSH|^~\\&|%s|LAB|MEDSCOPE|MEDSCOPE|20000101000000||ACK^Q11^ACK|1|P|2.5.1"
           % app)
    lines = [msh]
    if with_sft:
        lines.append("SFT|NextGen Healthcare|%s|%s|build-lab" % (version, product))
    lines.append("MSA|AA|MEDSCOPE1")
    return "\r".join(lines) + "\r"


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            self.request.recv(8192)   # read (and ignore) the incoming query
        except OSError:
            pass
        ack = _ack(os.environ.get("MEDSCOPE_MOCK", "mirth-vuln"))
        self.request.sendall(VT + ack.encode() + FS + CR)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 2575
    with socketserver.TCPServer(("127.0.0.1", port), Handler) as srv:
        srv.serve_forever()
