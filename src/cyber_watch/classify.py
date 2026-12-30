"""Turning one feed entry into a scored Item, or recognising it as a resolution notice."""

from __future__ import annotations

import re

from .config import FeedSource, Thresholds
from .models import Entry, Item, Resolution
from .rules import (
    BIG_IMPACT,
    CORE_DEPS,
    FOREIGN,
    INCIDENT_TITLE,
    LIVE,
    PIR,
    RES_MAJOR,
    RES_UK,
    RETRO,
    core_critical,
    dep_of,
    is_resolution,
    resilience_score,
    score,
    uk_publisher,
)
from .text import clean

BODY_LIMIT = 600
PIR_BODY_LIMIT = 300

_PUBLISHER_SUFFIX = re.compile(r"(.+?)\s+-\s+([^-]{2,60})$")
_PIR_PREFIX = re.compile(
    r"^(preliminary )?(post[- ]?incident (review|report)|pir)( \(pir\))?\s*[-:–]?\s*", re.I
)


def display_name(feed: FeedSource) -> str:
    """A provider name for titles: "Azure status" becomes "Azure"."""
    return feed.name.removesuffix(" status").removesuffix(" service availability")


def _title_and_body(feed: FeedSource, entry: Entry) -> tuple[str, str]:
    title = clean(entry.get("title", ""))
    body = clean(entry.get("summary", ""))[:BODY_LIMIT]
    if feed.kind == "search":
        # Google News titles end " - Publisher" and the summary just repeats the title
        publisher = ""
        match = _PUBLISHER_SUFFIX.match(title)
        if match:
            title, publisher = match.group(1).strip(), match.group(2).strip()
        if body.lower().startswith(title.lower()[:60]):
            body = ""
        if publisher:
            body = f"Reported by {publisher}."
    elif body.lower().startswith(title.lower()) and len(body) - len(title) < 60:
        body = ""
    return title, body


def _with_provider(feed: FeedSource, title: str) -> str:
    """Prefix a status page title with the provider, unless it already names it."""
    name = display_name(feed)
    last_word = name.split()[-1].lower()
    already = name.lower() in title.lower() or (last_word != "cloud" and last_word in title.lower())
    return title if already else f"{name}: {title}"


def resolution(feed: FeedSource, entry: Entry, when: int) -> Resolution | None:
    """A status page update saying an incident is over."""
    if feed.kind != "status" or not feed.dep:
        return None
    title, body = _title_and_body(feed, entry)
    if not is_resolution(title, body):
        return None
    return Resolution(
        dep=feed.dep,
        source=feed.name,
        title=_with_provider(feed, title),
        link=entry.get("link", ""),
        when=when,
    )


def feed_item(
    feed: FeedSource, entry: Entry, limits: Thresholds, watchlist: tuple[str, ...]
) -> Item | None:
    """Score one feed entry. None means it should be dropped entirely."""
    title, body = _title_and_body(feed, entry)
    link = entry.get("link", "")
    search = feed.kind == "search"
    looks_back = feed.provider_outages or feed.major_only
    if search and not INCIDENT_TITLE.search(title):
        return None  # matched words deep in an unrelated article
    text = f"{title} {body}"
    if looks_back and RETRO.search(title):
        # About an outage that is over, or its aftermath: worth a digest line for a core
        # provider, never an alert. No provider tag, so it can't merge into a live outage.
        if dep_of(title) not in CORE_DEPS:
            return None
        return Item(
            source=feed.name,
            title=title,
            link=link,
            body=body,
            score=limits.global_min,
            kind="resilience",
            cap=limits.global_min,
        )

    # Searches also return foreign stories: UK only if a UK outlet published it (or it says
    # so), and no other country is named
    uk_feed = bool(uk_publisher(entry)) and not FOREIGN.search(text) if search else feed.uk
    total, uk, pub = score(f"{feed.vendor} {title} {body}" + (" UK" if uk_feed else ""), watchlist)
    kind, dep = "", ""
    status = feed.kind == "status"
    source_dep = feed.dep if status else dep_of(text, infrastructure=feed.major_only)

    if status and source_dep in CORE_DEPS and PIR.search(title):
        # A core provider's post-incident review: not urgent, but worth reading in the digest
        what = _PIR_PREFIX.sub("", title) or title
        return Item(
            source=feed.name,
            title=f"{display_name(feed)} post-incident review: {what}",
            link=link,
            body=body[:PIR_BODY_LIMIT],
            score=limits.global_min,
            kind="resilience",
        )

    outage = resilience_score(
        title, body, status_source=status, uk_source=feed.public or uk_feed, dep=source_dep
    )
    if outage and outage >= total:
        total, kind, dep = outage, "resilience", source_dep
        uk = (
            uk
            or bool(RES_UK.search(text))
            or feed.public
            or uk_feed
            or core_critical(dep, text, news=not status)
        )
    if status and not outage:
        total = 0  # maintenance, resolved notices or minor blips: never alert
    if status:
        title = _with_provider(feed, title)

    severity = ""
    if feed.public and total:
        if not pub:
            total += 4
        uk = pub = True
        # NHS England alerts carry a severity category: High, Medium or Low
        severity = next((t.get("term", "") for t in (entry.get("tags") or [])), "")
        if severity:
            title = f"[{severity}] {title}"
        if severity.lower() == "high":
            total += 4

    item = Item(
        source=feed.name,
        title=title,
        link=link,
        body=body,
        score=total,
        uk=uk,
        pub=pub,
        kind="resilience" if kind else "",
        dep=dep,
    )
    outage_alert = min(limits.urgent_min, limits.uk_outage_urgent) - 1
    if feed.provider_outages and not (LIVE.search(title) or RES_MAJOR.search(title)):
        item.cap = outage_alert  # not clearly live: digest only
    if feed.major_only and not (RES_MAJOR.search(title) or BIG_IMPACT.search(title)):
        item.cap = outage_alert  # a local fault: digest only
    if feed.public and total and severity and severity.lower() != "high":
        item.cap = limits.pub_urgent - 1  # medium and low go to the digest
    return item
