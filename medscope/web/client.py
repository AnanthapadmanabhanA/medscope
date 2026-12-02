"""Minimal read-only HTTP client for the FHIR (and later DICOMweb) probes.

Deliberately tiny: GET only, no state, sensible timeouts. The fingerprint
modules depend only on a ``get_json(path, headers=None)`` method, so tests can
substitute a fake client and never touch the network.
"""
from __future__ import annotations

import httpx


class HttpClient:
    def __init__(self, base_url: str, *, verify_tls: bool = True,
                 timeout: float = 10.0, follow_redirects: bool = True):
        self.base_url = base_url.rstrip("/")
        self._client = httpx.Client(
            verify=verify_tls,
            timeout=timeout,
            follow_redirects=follow_redirects,
            headers={"User-Agent": "medscope (read-only recon; authorized testing only)"},
        )

    def get_json(self, path: str, headers: dict | None = None) -> httpx.Response:
        url = self.base_url + (path if path.startswith("/") else "/" + path)
        return self._client.get(url, headers=headers or {})

    def close(self) -> None:
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
