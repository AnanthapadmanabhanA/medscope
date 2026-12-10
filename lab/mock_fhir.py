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
    "secured": {"name": "HAPI FHIR", "version": "6.0.0"},
}


def _capability(profile: str) -> dict:
    sw = _PROFILES.get(profile, _PROFILES["hapi-vuln"])
    rest = {"mode": "server"}
    if profile == "secured":
        rest["security"] = {"cors": True, "service": [
            {"coding": [{"code": "SMART-on-FHIR"}]}]}
    return {
        "resourceType": "CapabilityStatement",
        "status": "active",
        "fhirVersion": "4.0.1",
        "software": sw,
        "rest": [rest],
    }


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body=None, ctype="application/fhir+json"):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(code)
        if data:
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def do_GET(self):
        profile = os.environ.get("MEDSCOPE_MOCK", "hapi-vuln")
        path = self.path.split("?")[0].rstrip("/")
        secured = profile == "secured"
        if path == "/metadata":
            self._send(200, _capability(profile))
        elif path == "/Patient":
            # exposure probe: open server answers an unauthenticated count query
            if secured:
                self._send(401)
            else:
                self._send(200, {"resourceType": "Bundle", "type": "searchset",
                                 "total": 20483})
        elif path == "/.well-known/smart-configuration":
            if secured:
                self._send(200, {"token_endpoint": "https://auth.example/token",
                                 "authorization_endpoint": "https://auth.example/authorize"})
            else:
                self._send(404)
        else:
            self._send(404)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
