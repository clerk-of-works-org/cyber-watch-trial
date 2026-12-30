"""Text helpers: cleaning feed text, headline words, names, shortening and times."""

from __future__ import annotations

import calendar
import html
import re
from datetime import datetime

from .models import Entry

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

# Words too common in security headlines to say anything about which story it is
STOP = frozenset(
    """
    with from that this have been after their about into over says said hits attack attacks
    cyber security flaw bug bugs patch patches patched vulnerability vulnerabilities update
    updates critical what your more than could will just exploited exploit hackers hacked warns
    warning fixes fixed flaws data users software added cisa actively known high medium low
    release releases address addresses advisory advisories multiple breach breaches pwned
    accounts claim claims ransomware outage outages detected internet news
    """.split()
)

# Sizes used when looking for a paragraph that a feed has repeated.
_REPEAT_WINDOW = 40
_REPEAT_SCAN = 400


def clean(text: str | None) -> str:
    """Strip HTML, unescape entities, collapse whitespace and cut a repeated paragraph."""
    text = re.sub(r"<[^>]+>", " ", text or "")
    text = re.sub(r"\s+", " ", html.unescape(text).replace("\xa0", " ")).strip()
    # Some feeds repeat the same paragraph: cut where the repeat starts
    for i in range(max(0, min(len(text), _REPEAT_SCAN) - _REPEAT_WINDOW)):
        again = text.find(text[i : i + _REPEAT_WINDOW], i + _REPEAT_WINDOW)
        if again > 0:
            return text[:again].strip()
    return text


def stem(word: str) -> str:
    """Crude suffix stripping, so "linked" and "link" compare equal."""
    for suffix in ("ing", "ed", "es", "s"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 4:
            return word[: -len(suffix)]
    return word


def tokens(title: str) -> set[str]:
    """Distinctive headline words, stemmed, used to match coverage of the same story."""
    text = CVE_RE.sub(" ", title.lower())
    return {stem(w) for w in re.findall(r"[a-z0-9]{4,}", text) if w not in STOP and not w.isdigit()}


def names(title: str) -> set[str]:
    """Likely names in a headline (a gang, product, place or organisation).

    Capitalised words after the first count. Title Case headlines capitalise everything,
    so there only CamelCase words (such as "BlackSuit") count.
    """
    words = re.findall(r"[A-Za-z][A-Za-z0-9]*", title)
    long_words = [w for w in words if len(w) >= 4]
    title_case = bool(long_words) and (
        sum(w[0].isupper() for w in long_words) / len(long_words) >= 0.7
    )
    found: set[str] = set()
    for i, word in enumerate(words):
        camel = word[0].isupper() and any(c.isupper() for c in word[1:]) and not word.isupper()
        capitalised = i > 0 and not title_case and word[0].isupper()
        if (camel or capitalised) and len(word) >= 4:
            stemmed = stem(word.lower())
            if stemmed not in STOP:
                found.add(stemmed)
    return found


def short(text: str, limit: int = 90) -> str:
    """Cut a headline at a whole word so phones don't truncate it mid-word."""
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0].rstrip(",;:-– ") + "…"


def iso_ts(value: str | None) -> int | None:
    """Unix time from an ISO 8601 string, or None if it can't be read."""
    if not value:
        return None
    try:
        return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return None


def entry_ts(entry: Entry) -> int | None:
    """When a feed entry was last updated or published, as Unix time."""
    stamps = [
        calendar.timegm(t)
        for t in (entry.get("updated_parsed"), entry.get("published_parsed"))
        if t
    ]
    if stamps:
        return max(stamps)
    ts = entry.get("ts")
    return int(ts) if isinstance(ts, int | float) else None


def duration(seconds: int) -> str:
    """A short human duration such as "3h 58m" or "45m"."""
    minutes = max(1, round(seconds / 60))
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m" if minutes else f"{hours}h"
    return f"{minutes}m"


def plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"
