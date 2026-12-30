"""Optional one-line summaries from Claude, used only when ANTHROPIC_API_KEY is set."""

from __future__ import annotations

import logging
from collections.abc import Callable

from .http import Http

log = logging.getLogger(__name__)

API_URL = "https://api.anthropic.com/v1/messages"
MODEL = "claude-haiku-5-5"
MAX_TOKENS = 120

Summariser = Callable[[str, str], "str | None"]


def claude_summariser(http: Http, api_key: str) -> Summariser:
    def summarise(title: str, body: str) -> str | None:
        prompt = (
            "In one plain sentence, say what happened and who is affected. "
            f"Title: {title}\nText: {body}"
        )
        try:
            response = http.post(
                API_URL,
                headers={"x-api-key": api_key, "anthropic-version": "2023-06-01"},
                json={
                    "model": MODEL,
                    "max_tokens": MAX_TOKENS,
                    "messages": [{"role": "user", "content": prompt}],
                },
                timeout=30,
            )
            return str(response.json()["content"][0]["text"]).strip()
        except Exception as e:
            log.warning("summary: %s", e)
            return None

    return summarise


def no_summary(title: str, body: str) -> str | None:
    return None
