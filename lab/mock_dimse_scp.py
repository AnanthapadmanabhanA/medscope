"""Zero-config mock DICOM DIMSE SCP for demoing medscope locally.

Runs a Verification (C-ECHO) SCP that advertises configurable implementation
identifiers, so you can see medscope read them off a real association. Choose
the advertised identity with MEDSCOPE_MOCK:
  "dcmtk-vuln"    -> OFFIS_DCMTK_368  (matches CVE-2024-27628 and CVE-2024-34509)
  "dcmtk-patched" -> OFFIS_DCMTK_369  (clean)
  "pynetdicom"    -> pynetdicom's own identifiers (no override)

    python3 lab/mock_dimse_scp.py 11112

Requires pynetdicom (pip install 'medscope[dicom]'). Read-only demo, no storage.
"""
from __future__ import annotations

import os
import sys

from pynetdicom import AE, evt
from pynetdicom.sop_class import (
    CTImageStorage,
    StudyRootQueryRetrieveInformationModelFind,
    StudyRootQueryRetrieveInformationModelMove,
    Verification,
)

_PROFILES = {
    "dcmtk-vuln": ("1.2.276.0.7230010.3.0.3.6.8", "OFFIS_DCMTK_368"),
    "dcmtk-patched": ("1.2.276.0.7230010.3.0.3.6.9", "OFFIS_DCMTK_369"),
}


def _handle_echo(event):
    return 0x0000  # Success


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 11112
    profile = os.environ.get("MEDSCOPE_MOCK", "dcmtk-vuln")

    ae = AE(ae_title="MEDSCOPE-LAB")
    # accept C-ECHO plus storage and query/retrieve so capability enumeration
    # sees a realistic exposed surface
    ae.add_supported_context(Verification)
    ae.add_supported_context(CTImageStorage)
    ae.add_supported_context(StudyRootQueryRetrieveInformationModelFind)
    ae.add_supported_context(StudyRootQueryRetrieveInformationModelMove)
    if profile in _PROFILES:
        uid, name = _PROFILES[profile]
        ae.implementation_class_uid = uid
        ae.implementation_version_name = name

    ae.start_server(("127.0.0.1", port),
                    evt_handlers=[(evt.EVT_C_ECHO, _handle_echo)])
