"""Shared fixtures: real configuration, a temporary database and a recording notifier."""

from __future__ import annotations

import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from cyber_watch.app import RunResult, run_once
from cyber_watch.config import Config, load_config
from cyber_watch.models import Entry, Fetched, Item, Notification, Post, ProbeResult
from cyber_watch.notify import NtfyNotifier
from cyber_watch.store import Store

REPO = Path(__file__).resolve().parent.parent
LONDON = ZoneInfo("Europe/London")
TEST_WATCHLIST = ("microsoft", "fortinet", "cisco")


class RecordingNotifier:
    def __init__(self) -> None:
        self.sent: list[Notification] = []
        self.fail = False

    def send(self, notification: Notification) -> bool:
        if self.fail:
            return False
        self.sent.append(notification)
        return True


@pytest.fixture
def config() -> Config:
    base = load_config(REPO / "config", env={"NTFY_TOPIC": "t"})
    return replace(base, alerts=replace(base.alerts, watchlist=TEST_WATCHLIST))


@dataclass
class World:
    """Drives runs at chosen times with chosen source contents, like the live monitor."""

    config: Config
    store: Store
    notifier: RecordingNotifier = field(default_factory=RecordingNotifier)
    epss: dict[str, float] = field(default_factory=dict)
    now: int = 0
    _ids: int = 0

    def at(self, day: int, hour: int, minute: int = 0) -> datetime:
        return datetime(2026, 12, day, hour, minute, tzinfo=LONDON)

    def run(
        self,
        when: datetime,
        *,
        feeds: Mapping[str, list[Entry] | None] | None = None,
        social: Sequence[Post] = (),
        items: Mapping[str, list[tuple[str, Item]]] | None = None,
        probes: Mapping[str, ProbeResult] | None = None,
        kev: list[dict[str, Any]] | None = None,
    ) -> list[Notification]:
        self.now = int(when.timestamp())
        fetched = Fetched(
            feeds={f.name: [] for f in self.config.feeds}
            | {p.name: [] for p in self.config.govuk_pages}
            | {"Hacker News": []}
            | dict(feeds or {}),
            social={"Bluesky": list(social), "Mastodon": []},
            items={"Ransomware claims": [], "Have I Been Pwned": [], "Cloudflare Radar": []}
            | dict(items or {}),
            kev=[] if kev is None else kev,
            probes={p.name: ProbeResult(ok=True) for p in self.config.probes} | dict(probes or {}),
        )
        before = len(self.notifier.sent)
        self.last: RunResult = run_once(
            self.config,
            self.store,
            fetched,
            self.notifier,
            when,
            epss=lambda cves: {c: self.epss[c] for c in cves if c in self.epss},
        )
        return self.notifier.sent[before:]

    def warm_up(self, day: int, hour: int) -> None:
        """The first two runs: a silent baseline, then an empty run."""
        self.run(self.at(day, hour))
        self.run(self.at(day, hour, 30))

    # ---------- entry builders ----------

    def _next(self, prefix: str) -> str:
        self._ids += 1
        return f"{prefix}{self._ids}"

    def news(self, title: str, publisher: str, host: str, hours_ago: float | None = None) -> Entry:
        """A Google News search result."""
        key = self._next("g")
        entry: dict[str, Any] = {
            "id": key,
            "link": f"https://news.google.com/{key}",
            "title": f"{title} - {publisher}",
            "summary": title,
            "source": {"href": f"https://{host}"},
        }
        if hours_ago is not None:
            entry["updated_parsed"] = time.gmtime(self.now - int(hours_ago * 3600))
        return entry

    def entry(
        self, title: str, body: str = "", *, minutes_ago: int | None = None, **extra: Any
    ) -> Entry:
        """A plain feed or status page entry."""
        key = self._next("e")
        entry: dict[str, Any] = {
            "id": key,
            "link": f"https://example.org/{key}",
            "title": title,
            "summary": body,
            **extra,
        }
        if minutes_ago is not None:
            entry["updated_parsed"] = time.gmtime(self.now - minutes_ago * 60)
        return entry

    def post(self, text: str, minutes_ago: int = 2) -> Post:
        key = self._next("b")
        return Post(
            id=key,
            src="Bluesky",
            link=f"https://bsky.app/{key}",
            text=text,
            ts=self.now - minutes_ago * 60,
        )


@pytest.fixture
def world(config: Config, tmp_path: Path) -> Iterator[World]:
    store = Store(tmp_path / "state.db")
    yield World(config, store)
    store.close()


def titles(notifications: Sequence[Notification]) -> list[str]:
    return [n.title for n in notifications]


def as_payload(notification: Notification) -> dict[str, Any]:
    """The JSON ntfy receives, for snapshot comparison."""
    return NtfyNotifier(http=None, server="https://ntfy.sh", topic="t").payload(notification)  # type: ignore[arg-type]
