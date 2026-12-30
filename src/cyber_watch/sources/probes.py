"""Own checks of key services."""

from __future__ import annotations

import time

import requests

from ..http import Http
from ..models import ProbeResult


def run_probe(http: Http, url: str, slow_seconds: float) -> ProbeResult:
    """Up unless the service times out, refuses the connection or answers with a 5xx."""
    start = time.monotonic()
    try:
        response = http.get(
            url,
            headers={"Accept": "application/dns-json, */*"},
            allow_redirects=False,
            check=False,
        )
    except requests.Timeout:
        return ProbeResult(ok=False, reason="timed out")
    except Exception as e:
        return ProbeResult(ok=False, reason=type(e).__name__)
    seconds = time.monotonic() - start
    if response.status_code >= 500:
        return ProbeResult(ok=False, reason=f"HTTP {response.status_code}")
    if seconds >= slow_seconds:
        return ProbeResult(ok=False, slow_seconds=round(seconds, 1))
    return ProbeResult(ok=True)
