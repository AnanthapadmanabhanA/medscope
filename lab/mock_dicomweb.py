"""Zero-dependency mock DICOMweb/Orthanc server for demoing medscope locally.

Serves an Orthanc-style ``GET /system`` JSON. Choose the advertised version via
MEDSCOPE_MOCK: "orthanc-vuln" (1.5.7, default), "orthanc-patched" (1.12.4),
"secured" (/system returns 401, only a generic Server header leaks). No real PHI.

    python3 lab/mock_dicomweb.py 8042
"""
from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

_PROFILES = {
    "orthanc-vuln": ("1.5.7", False),
    "orthanc-patched": ("1.12.4", True),
}


def _system(version: str, secure: bool) -> dict:
    return {
        "ApiVersion": 23,
        "Version": version,
        "DatabaseVersion": 6,
        "Name": "MEDSCOPE-LAB",
        "DicomAet": "ORTHANC",
        "IsHttpServerSecure": secure,
    }


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        profile = os.environ.get("MEDSCOPE_MOCK", "orthanc-vuln")
        path = self.path.split("?")[0].rstrip("/")

        if profile == "secured":
            # auth on: /system is protected; only a proxy-style banner leaks
            self.send_response(401 if path == "/system" else 200)
            self.send_header("Server", "nginx/1.24.0")
            self.end_headers()
            return

        version, secure = _PROFILES.get(profile, _PROFILES["orthanc-vuln"])
        if path == "/system":
            body = json.dumps(_system(version, secure)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path in ("/studies", "/dicom-web/studies"):
            # exposure probe: an insecure server answers QIDO without auth
            if secure:
                self.send_response(401)
                self.end_headers()
            else:
                body = json.dumps([{"0020000D": {"vr": "UI", "Value": ["1.2.x"]}}]).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/dicom+json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        else:
            self.send_response(200)
            self.end_headers()

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8042
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
