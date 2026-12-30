"""RSS and Atom feeds, and GOV.UK service availability collections."""

from __future__ import annotations

import logging
from typing import Any

import feedparser

from ..config import GovukPages
from ..http import Http
from ..models import Entry
from ..text import iso_ts

log = logging.getLogger(__name__)

GOVUK_CONTENT_API = "https://www.gov.uk/api/content/"
MAX_NOTES = 5  # older notes are past the age limit anyway


def fetch_feed(http: Http, name: str, url: str) -> list[Entry] | None:
    """Entries of a feed, or None if it failed."""
    try:
        parsed = feedparser.parse(http.get(url).content)
        if parsed.bozo and not parsed.entries:
            raise ValueError("not a valid feed")
        return list(parsed.entries)
    except Exception as e:
        log.warning("%s: %s", name, e)
        return None


def _change_notes(page: dict[str, Any]) -> list[tuple[int, str]]:
    history = (page.get("details") or {}).get("change_history") or []
    notes = [
        (iso_ts(h.get("public_timestamp")) or 0, (h.get("note") or "").strip()) for h in history
    ]
    return sorted((n for n in notes if n[1]), reverse=True)


def fetch_govuk_pages(http: Http, pages: GovukPages) -> list[Entry] | None:
    """Recent change notes on GOV.UK pages, as feed-like entries.

    HMRC, for example, posts service problems and their fixes as change notes on GOV.UK
    ("We are currently experiencing some technical difficulties", "Issue resolved").
    The GOV.UK Content API is public and needs no key.
    """
    entries: list[Entry] = []
    ok = False
    for path in pages.paths:
        try:
            page = http.get(GOVUK_CONTENT_API + path.lstrip("/")).json()
        except Exception as e:
            log.warning("%s (%s): %s", pages.name, path, e)
            continue
        ok = True
        link = page.get("web_url") or f"https://www.gov.uk/{path.lstrip('/')}"
        for ts, note in _change_notes(page)[:MAX_NOTES]:
            entries.append(
                # No body: the page title ("...experiencing issues") would read as an outage
                {
                    "id": f"govuk:{path}:{ts}",
                    "title": note,
                    "summary": "",
                    "link": link,
                    "ts": ts or None,
                }
            )
    return entries if ok else None
