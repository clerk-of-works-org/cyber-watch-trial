"""A small HTTP client with a fixed user agent and timeouts on every request."""

from __future__ import annotations

from typing import Any

import requests

from . import __version__

USER_AGENT = f"cyber-watch/{__version__} (+https://github.com/clerk-of-works-org/cyber-watch-trial)"
DEFAULT_TIMEOUT = 15.0


class Http:
    """Thin wrapper over a requests session. Raises for HTTP errors unless told not to."""

    def __init__(self, session: requests.Session | None = None) -> None:
        self.session = session or requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT

    def get(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        allow_redirects: bool = True,
        check: bool = True,
    ) -> requests.Response:
        response = self.session.get(
            url, params=params, headers=headers, timeout=timeout, allow_redirects=allow_redirects
        )
        if check:
            response.raise_for_status()
        return response

    def post(
        self,
        url: str,
        *,
        json: Any = None,
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        check: bool = True,
    ) -> requests.Response:
        response = self.session.post(url, json=json, data=data, headers=headers, timeout=timeout)
        if check:
            response.raise_for_status()
        return response
