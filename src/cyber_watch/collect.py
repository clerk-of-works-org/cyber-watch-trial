"""Turning everything fetched in one run into new scored items."""

from __future__ import annotations

import logging
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from .classify import feed_item, resolution
from .config import Config, FeedSource
from .models import Entry, Fetched, Item, Post, ProbeResult, Resolution
from .rules import RES_UK, dep_name, first_hand_dep
from .store import Store
from .text import CVE_RE, clean, entry_ts

log = logging.getLogger(__name__)

HOUR = 3600
SOCIAL_WINDOW = HOUR
SOCIAL_COOL_OFF = 6 * HOUR
OUTAGE_NEWS_MAX_AGE = 12 * HOUR
EPSS_MAX_CVES = 100

EpssLookup = Callable[[Sequence[str]], Mapping[str, float]]


@dataclass
class Collected:
    items: list[Item] = field(default_factory=list)
    resolutions: list[Resolution] = field(default_factory=list)
    recovered: list[str] = field(default_factory=list)
    failing: list[str] = field(default_factory=list)
    news_ok: int = 0
    news_total: int = 0


def _crowd_feed(name: str) -> FeedSource:
    """Reddit and Hacker News are read like feeds, but have no entry in sources.toml."""
    return FeedSource(name=name, url="", kind="news")


class Collector:
    def __init__(self, config: Config, store: Store, now: int, epss: EpssLookup) -> None:
        self.config = config
        self.store = store
        self.now = now
        self.epss = epss
        self.limits = config.thresholds
        self.feeds = {f.name: f for f in config.feeds}
        for pages in config.govuk_pages:
            self.feeds[pages.name] = FeedSource(
                name=pages.name, url="", kind="status", dep=pages.dep, uk=True, public=True
            )

    def collect(self, fetched: Fetched) -> Collected:
        out = Collected()
        for name, entries in fetched.feeds.items():
            feed = self.feeds.get(name) or _crowd_feed(name)
            crowd = name.startswith("r/") or name == "Hacker News"
            if not crowd:
                out.news_total += 1
            if entries is None:
                out.failing.append(name)
                continue
            if not crowd:
                out.news_ok += 1
            self._feed(feed, entries, crowd, out)
        for name, posts in fetched.social.items():
            if posts is None:
                out.failing.append(name)
                continue
            baseline = self._baseline(name)
            for post in posts:
                if baseline:
                    self.store.mark_seen(post.id, self.now)
                else:
                    self._social_post(post)
        if fetched.kev is None:
            out.failing.append("CISA KEV")
        else:
            out.items.extend(self._kev(fetched.kev))
        for name, keyed in fetched.items.items():
            if keyed is None:
                out.failing.append(name)
                continue
            baseline = self._baseline(name)
            for key, item in keyed:
                if self.store.mark_seen(key, self.now) and not baseline:
                    out.items.append(item)

        self._add_epss(out.items)
        for item in out.items:
            if item.cap is not None:
                item.score = min(item.score, item.cap)
        out.items = [i for i in out.items if not self._muted(i)]
        out.items += self._social_items()
        probe_items, recovered = self._probe_items(fetched.probes)
        out.items += probe_items
        out.recovered += recovered
        return out

    # ---------- feeds ----------

    def _baseline(self, name: str, version: str = "") -> bool:
        """A source seen for the first time is recorded silently, so adding one never floods."""
        key = f"src{version}:{name}"
        first = self.store.meta(key) is None
        self.store.set_meta(key, 1)
        return first

    def _feed(self, feed: FeedSource, entries: list[Entry], crowd: bool, out: Collected) -> None:
        status = feed.kind == "status"
        # Status pages are keyed on each update, so a resolution reappears as a new entry.
        # Version 2 of their baseline marks the switch to that keying, so old updates stay quiet.
        baseline = self._baseline(feed.name, "2" if status else "")
        max_age = self.limits.max_age_hours * HOUR
        for entry in entries:
            key = entry.get("id") or entry.get("link")
            if not key:
                continue
            when = entry_ts(entry)
            if status:
                key = f"{key}@{when or ''}"
            if not self.store.mark_seen(key, self.now) or baseline:
                continue
            if when and self.now - when > max_age:
                continue
            if feed.provider_outages and (when or self.now) < self.now - OUTAGE_NEWS_MAX_AGE:
                continue  # outage news more than 12 hours old is too late to act on
            if done := resolution(feed, entry, when or self.now):
                out.resolutions.append(done)
                continue
            item = feed_item(feed, entry, self.limits, self.config.alerts.watchlist)
            if item is None or (status and item.kind != "resilience"):
                continue  # status pages only matter for outages
            out.items.append(item)
            if crowd:
                text = clean(f"{entry.get('title', '')} {entry.get('summary', '')}")
                src = "Hacker News" if feed.name == "Hacker News" else "Reddit"
                self._social_post(
                    Post(id="s:" + key, src=src, link=entry.get("link", ""), text=text, ts=when)
                )

    def _kev(self, vulns: list[dict[str, object]]) -> list[Item]:
        baseline = self._baseline("CISA KEV")
        items = []
        for v in vulns:
            cve = str(v["cveID"])
            if not self.store.mark_seen("kev:" + cve, self.now) or baseline:
                continue
            who = f"{v['vendorProject']} {v['product']}"
            hits = sum(1 for w in self.config.alerts.watchlist if w in who.lower())
            items.append(
                Item(
                    source="CISA KEV",
                    title=f"{cve}: {who} added to CISA KEV (actively exploited)",
                    link=f"https://nvd.nist.gov/vuln/detail/{cve}",
                    body=str(v.get("shortDescription", "")),
                    score=6 + 3 * hits,
                    kev=True,
                )
            )
        return items

    def _add_epss(self, items: list[Item]) -> None:
        """Boost CVEs that FIRST's EPSS model rates as likely to be exploited soon."""
        cves = sorted(
            {c.upper() for i in items if not i.kind for c in CVE_RE.findall(f"{i.title} {i.body}")}
        )[:EPSS_MAX_CVES]
        if not cves:
            return
        scores = self.epss(cves)
        for item in items:
            found = [
                scores[c.upper()]
                for c in CVE_RE.findall(f"{item.title} {item.body}")
                if c.upper() in scores
            ]
            if not found or item.kind:
                continue
            top = max(found)
            item.score += 3 if top >= 0.5 else 1 if top >= 0.1 else 0
            if top >= 0.1:
                item.body = f"Exploit likelihood (EPSS): {round(top * 100)}%. {item.body}"

    def _muted(self, item: Item) -> bool:
        title = item.title.lower()
        return any(phrase in title for phrase in self.config.alerts.mute)

    # ---------- social ----------

    def _social_post(self, post: Post) -> None:
        """Store a post if it looks like someone reporting a provider problem."""
        dep = first_hand_dep(post.text)
        if not dep:
            return
        posted = post.ts or self.now
        if self.now - posted > SOCIAL_WINDOW:
            return  # older posts found by search do not count towards an early warning
        if not self.store.mark_seen(post.id, self.now):
            return
        uk = bool(RES_UK.search(post.text))
        self.store.add_social(
            post_id=post.id,
            ts=min(posted, self.now),
            dep=dep,
            src=post.src,
            link=post.link,
            text=post.text[:300],
            uk=uk,
        )

    def _social_items(self) -> list[Item]:
        """Turn clusters of reports about one provider into early warnings."""
        by_dep = defaultdict(list)
        for row in self.store.social_since(self.now - SOCIAL_WINDOW):
            by_dep[row["dep"]].append(row)
        items = []
        limits = self.limits
        for dep, posts in by_dep.items():
            count = len(posts)
            last = self.store.meta_float(f"social:{dep}")
            if count < limits.social_min or self.now - last < SOCIAL_COOL_OFF:
                continue
            self.store.set_meta(f"social:{dep}", self.now)
            sources = Counter(p["src"] for p in posts)
            where = ", ".join(
                f"{k} ({v})" for k, v in sorted(sources.items(), key=lambda kv: -kv[1])
            )
            sample = max(posts, key=lambda p: (p["uk"], len(p["text"])))
            items.append(
                Item(
                    source="Social reports",
                    title=f"{dep_name(dep)}: {count} people reporting problems in the last hour",
                    link=sample["link"],
                    body=f'Unconfirmed. From {where}. Example: "{sample["text"][:160]}"',
                    score=6 + (3 if count >= limits.social_urgent else 0),
                    uk=any(p["uk"] for p in posts),
                    kind="resilience",
                    dep=dep,
                )
            )
        return items

    # ---------- service checks ----------

    def _probe_items(self, results: Mapping[str, ProbeResult]) -> tuple[list[Item], list[str]]:
        """Alert after two failed or slow checks in a row. Returns (items, recovered names)."""
        items: list[Item] = []
        recovered: list[str] = []
        failed = [n for n, r in results.items() if not r.ok and not r.slow]
        slow = [n for n, r in results.items() if r.slow]
        if len(failed) > len(results) / 2 or len(slow) > len(results) / 2:
            # Most checks failing at once points at GitHub's own network, not the services
            log.warning(
                "%d failed and %d slow of %d service checks: skipping",
                len(failed),
                len(slow),
                len(results),
            )
            return items, recovered
        for probe in self.config.probes:
            result = results.get(probe.name, ProbeResult(ok=True))
            key = f"probe:{probe.name}"
            if result.ok:
                self.store.set_meta(key + ":seen_up", 1)
                if self.store.meta(key + ":alerted") == "1":
                    recovered.append(probe.name)
                self.store.set_meta(key, 0)
                self.store.set_meta(key + ":alerted", 0)
                continue
            if self.store.meta(key + ":seen_up") != "1":
                continue  # never answered from here: a check that cannot work, not an outage
            fails = int(self.store.meta(key) or 0) + 1
            self.store.set_meta(key, fails)
            if fails != 2:
                continue
            self.store.set_meta(key + ":alerted", 1)
            where = "Checked from GitHub's US servers."
            if result.slow:
                title = (
                    f"{probe.name} responding slowly ({result.slow_seconds}s, 2 checks in a row)"
                )
                body = f"Unconfirmed. Slow responses often come before an outage. {where}"
            else:
                title = f"{probe.name} not responding (2 checks in a row)"
                body = f"Unconfirmed. Last check: {result.reason}. {where}"
            items.append(
                Item(
                    source="Service checks",
                    title=title,
                    link=probe.url,
                    body=body,
                    score=6 if result.slow else 9,
                    uk=probe.uk,
                    pub=probe.public and not result.slow,
                    kind="resilience",
                    dep=probe.dep,
                )
            )
        return items, recovered
