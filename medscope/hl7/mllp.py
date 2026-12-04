"""Minimal MLLP (Minimal Lower Layer Protocol) client for HL7 v2 probing.

MLLP frames a message as  <VT> message <FS><CR>  over a raw TCP socket. This
module does just enough to send one message and read one framed reply.

Safety: medscope stays read-only. The probe sends a single **QBP^Q11 query**
(a read-only query message, from sending application "MEDSCOPE") — never an
ADT/ORM/ORU that would create or update clinical data. A receiver may still log
or reject it, so like everything here it is for authorized testing only. For a
fully passive, zero-network check, parse a captured message instead
(``medscope hl7 --file message.hl7``).
"""
from __future__ import annotations

import socket
from typing import Optional

VT = b"\x0b"   # start block
FS = b"\x1c"   # end block
CR = b"\x0d"


def frame(message: str) -> bytes:
    return VT + message.encode("utf-8", "replace") + FS + CR


def deframe(data: bytes) -> str:
    return data.replace(VT, b"").replace(FS, b"").decode("utf-8", "replace").strip()


def query_message(sending_app: str = "MEDSCOPE",
                  control_id: str = "MEDSCOPE1") -> str:
    """A minimal, read-only QBP^Q11 query used only to elicit an identifying ACK."""
    seg_msh = ("MSH|^~\\&|%s|MEDSCOPE|||20000101000000||QBP^Q11^QBP_Q11|%s|P|2.5.1"
               % (sending_app, control_id))
    seg_qpd = "QPD|Q11^Query^MEDSCOPE|%s" % control_id
    seg_rcp = "RCP|I"
    return "\r".join([seg_msh, seg_qpd, seg_rcp]) + "\r"


def probe(host: str, port: int, *, timeout: float = 10.0,
          sending_app: str = "MEDSCOPE", send: bool = True) -> Optional[str]:
    """Connect, optionally send one QBP query, return the deframed reply text
    (or None if nothing was received)."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        if send:
            sock.sendall(frame(query_message(sending_app=sending_app)))
        buf = bytearray()
        while True:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            buf.extend(chunk)
            if FS in chunk:        # end of an MLLP block
                break
    text = deframe(bytes(buf))
    return text or None
