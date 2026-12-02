"""Zero-dependency mock FHIR server for demoing/ testing medscope locally.

Serves a CapabilityStatement at /metadata. Choose the advertised software via
the MEDSCOPE_MOCK env var: "hapi-vuln" (default), "hapi-patched", "firely",
"unknown". No real PHI, no external deps.

    python3 lab/mock_fhir.py 8080
"""
from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

_PROFILES = {
    "hapi-vuln": {"name": "HAPI FHIR", "version": "5.3.0"},
    "hapi-patched": {"name": "HAPI FHIR", "version": "6.0.0"},
    "firely": {"name": "Firely Server", "version": "4.9.0"},
    "unknown": {"name": "AcmeCustomFHIR", "version": "1.2.3"},
}


def _capability(profile: str) -> dict:
    sw = _PROFILES.get(profile, _PROFILES["hapi-vuln"])
    return {
        "resourceType": "CapabilityStatement",
        "status": "active",
        "fhirVersion": "4.0.1",
        "software": sw,
        "rest": [{"mode": "server"}],
    }


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.rstrip("/") == "/metadata":
            body = json.dumps(_capability(os.environ.get("MEDSCOPE_MOCK",
                                                          "hapi-vuln"))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/fhir+json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
