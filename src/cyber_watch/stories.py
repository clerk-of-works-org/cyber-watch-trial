"""Grouping items from many sources into stories, and deciding how loudly to report them."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import Enum

from .config import Thresholds
from .models import Item, Story
from .rules import ENFORCEMENT, unconfirmed
from .store import Store
from .text import CVE_RE, names, stem, tokens

HOUR = 3600
DAY = 24 * HOUR
MATCH_WINDOW = 72 * HOUR
OUTAGE_MERGE_WINDOW = 6 * HOUR
NAME_WINDOW = 14 * DAY
ROUNDUP_CVES = 5  # more CVEs than this: a round-up article, never merged on CVE
STORED_CVES = 3  # stories naming more CVEs than this don't match on CVE
RARE_NAME_STORIES = 3  # a name in this many recent stories or fewer counts as unusual

# Everyday news words: sharing these says nothing about two stories being the same event
COMMON_NEWS = frozenset(
    stem(w)
    for w in """
    police council councils service services system systems users customers people staff
    patients public local city county borough national agency crime group gang network operation
    target targeted business businesses million report reports warn warns says said after over
    under school schools university hospital hospitals trust trusts government company companies
    record records online website email emails access issue issues problem problems major
    critical incident people residents behind against amid investigation investigating
    """.split()
)


class Level(Enum):
    IGNORE = "ignore"
    DIGEST = "digest"
    URGENT = "urgent"


def level(story: Story, limits: Thresholds) -> Level:
    score = story.effective
    if ENFORCEMENT.search(story.title):
        # Arrests and takedowns are worth knowing, but never worth waking you for
        return Level.DIGEST if score >= limits.min_score else Level.IGNORE
    if (
        score >= limits.urgent_min
        or (story.pub and score >= limits.pub_urgent)
        or (story.kind == "resilience" and story.uk and score >= limits.uk_outage_urgent)
    ):
        return Level.URGENT
    if score >= (limits.min_score if story.uk else limits.global_min):
        return Level.DIGEST
    return Level.IGNORE


@dataclass(frozen=True)
class Confirmation:
    """An official source confirming a story that so far only had early warnings."""

    story_id: int
    source: str
    title: str
    link: str


class StoryBook:
    """Matches new items to recent stories. One instance per run."""

    def __init__(self, store: Store, now: int) -> None:
        self.store = store
        self.now = now
        self.confirmations: list[Confirmation] = []
        self._name_counts: Counter[str] | None = None

    def _rarity(self) -> Counter[str]:
        """How many recent stories use each headline word, so unusual names stand out."""
        if self._name_counts is None:
            counts: Counter[str] = Counter()
            for toks in self.store.recent_tokens(self.now - NAME_WINDOW):
                counts.update(set(toks.split()))
            self._name_counts = counts
        return self._name_counts

    def find(
        self,
        cves: set[str],
        toks: set[str],
        kind: str = "",
        dep: str = "",
        item_names: frozenset[str] = frozenset(),
    ) -> Story | None:
        recent = self.store.stories_since(self.now - MATCH_WINDOW)
        if kind == "resilience" and dep:
            for story in recent:
                same = story.kind == "resilience" and story.dep == dep
                if same and story.ts > self.now - OUTAGE_MERGE_WINDOW:
                    return story
        for story in recent:
            theirs = story.cves
            if cves and theirs and cves & theirs and len(cves) <= 3 and len(theirs) <= 3:
                return story  # same CVE, and neither story is a multi-CVE round-up
            if not (toks and story.tokens):
                continue
            if cves and theirs and not (cves & theirs):
                continue  # both name CVEs and none match: different vulnerabilities
            shared = toks & story.tokens
            same_day = story.ts > self.now - DAY
            if len(toks) >= 3 and len(story.tokens) >= 3:
                overlap = len(shared) / min(len(toks), len(story.tokens))
                # Close wording matches any time; looser wording only within the same day
                if len(shared) >= 3 and (overlap >= 0.6 or (overlap >= 0.3 and same_day)):
                    return story
            # Same day, two shared words, one of them an unusual name (a gang, product or place)
            if same_day and len(shared) >= 2:
                known = item_names | story.names
                rarity = self._rarity()
                if any(
                    t in known and t not in COMMON_NEWS and rarity[t] <= RARE_NAME_STORIES
                    for t in shared
                ):
                    return story
        return None

    def ingest(self, item: Item) -> int | None:
        """Add an item to a matching story, or start a new one. Returns the story id."""
        cves = {m.upper() for m in CVE_RE.findall(f"{item.title} {item.body}")}
        if len(cves) > ROUNDUP_CVES:
            cves = set()
        stored_cves = cves if len(cves) <= STORED_CVES else set()
        # KEV and status page titles are boilerplate: match KEV by CVE and provider outages by
        # provider. Outages with no provider (a council's IT) still match on their headline.
        boilerplate = item.kev or (item.kind == "resilience" and item.dep)
        toks = set() if boilerplate else tokens(item.title)
        item_names = frozenset(names(item.title)) if toks else frozenset()
        story = self.find(cves, toks, item.kind, item.dep, item_names)
        if story is None:
            if item.score < 2 and not item.kev:
                return None
            return self.store.add_story(item, self.now, stored_cves, toks, item_names)
        if (
            story.status == "alerted"
            and all(unconfirmed(s) for s in story.sources)
            and not unconfirmed(item.source)
            and not any(c.story_id == story.id for c in self.confirmations)
        ):
            self.confirmations.append(Confirmation(story.id, item.source, item.title, item.link))
        self.store.merge_into(story, item, self.now, cves)
        return story.id
