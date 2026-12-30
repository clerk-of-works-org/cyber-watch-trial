"""How stories read on a phone: source names and emoji tags."""

from __future__ import annotations

import re

from .models import Story
from .rules import unconfirmed

_REPORTED_BY = re.compile(r"Reported by (.+?)\.$")


def publisher(story: Story) -> str:
    """The newspaper behind a news search result, if known."""
    match = _REPORTED_BY.match(story.body or "")
    return match.group(1) if match else ""


def display_sources(story: Story, search_names: frozenset[str], limit: int = 3) -> str:
    """Source names as a reader knows them: the newspaper, not "UK news: cyber attacks"."""
    pub = publisher(story)
    shown: list[str] = []
    for src in story.sources:
        name = (pub or "News search") if src in search_names else src
        if name not in shown:
            shown.append(name)
    extra = f" +{len(shown) - limit}" if len(shown) > limit else ""
    return ", ".join(shown[:limit]) + extra


def early_warning(story: Story) -> bool:
    return all(unconfirmed(s) for s in story.sources)


def alert_tags(story: Story, watchlist: tuple[str, ...]) -> tuple[str, ...]:
    """ntfy tags. Known tag names show as emoji on the lock screen."""
    if early_warning(story):
        kind = (
            ["cloud"]
            if story.kind == "resilience"
            else ["skull"]
            if "Ransomware claims" in story.sources
            else []
        )
        return ("warning", *kind, *(["classical_building"] if story.pub else []))
    tags = ["rotating_light"]
    if story.pub:
        tags.append("classical_building")  # marks UK public sector
    elif story.kind == "resilience":
        tags.append("cloud")
    elif story.cves or story.kev:
        tags.append("bug")
    blob = f"{story.title} {story.body} {' '.join(story.sources)}".lower()
    if any(w in blob for w in watchlist):
        tags.append("watchlist")
    return tuple(tags)
