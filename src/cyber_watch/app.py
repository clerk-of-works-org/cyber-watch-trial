"""One run: fetch, classify, group, alert, digest and record."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime

from .alerts import Alerter
from .collect import Collector, EpssLookup
from .config import Config
from .digest import maybe_send_digest
from .health import check_health
from .models import Fetched
from .notify import Notifier
from .store import Store
from .stories import StoryBook
from .summary import Summariser, no_summary

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class RunResult:
    items: int
    urgent: int
    digest: bool
    first_run: bool = False

    def __str__(self) -> str:
        if self.first_run:
            return f"First run: recorded {self.items} existing items, no alerts sent."
        return (
            f"Checked {self.items} new items, {self.urgent} urgent alerts, "
            f"digest sent: {self.digest}."
        )


def run_once(
    config: Config,
    store: Store,
    fetched: Fetched,
    notifier: Notifier,
    now_dt: datetime,
    *,
    epss: EpssLookup,
    summarise: Summariser = no_summary,
) -> RunResult:
    """Process one run's fetched data. Commits the store when done."""
    now = int(now_dt.timestamp())
    first_run = store.is_empty() and store.meta("initialised") is None
    store.set_meta("initialised", 1)

    collected = Collector(config, store, now, epss).collect(fetched)
    store.set_meta("failing", ", ".join(collected.failing))
    if first_run:
        store.commit()
        return RunResult(len(collected.items), 0, digest=False, first_run=True)

    book = StoryBook(store, now)
    touched: set[int] = set()
    for item in sorted(collected.items, key=lambda i: i.score, reverse=True):
        story_id = book.ingest(item)
        if story_id:
            touched.add(story_id)

    alerter = Alerter(config, store, notifier, now, summarise)
    urgent = alerter.send_urgent(touched)
    alerter.send_confirmations(book.confirmations)
    alerter.send_escalations(touched)
    alerter.send_resolutions(collected.resolutions)
    alerter.send_recovered(collected.recovered)
    digest = maybe_send_digest(config, store, notifier, now_dt)

    store.record_run(
        now=now,
        items=len(collected.items),
        news_ok=collected.news_ok,
        news_total=collected.news_total,
        alerts=urgent,
        digest=int(digest),
    )
    check_health(config, store, notifier, now)
    store.prune(now)
    store.commit()
    return RunResult(len(collected.items), urgent, digest)
