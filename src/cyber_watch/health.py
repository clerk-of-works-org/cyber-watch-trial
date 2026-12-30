"""Watching the watcher: broken-feed warnings and an external dead man's switch."""

from __future__ import annotations

import logging

from .config import Config
from .http import Http
from .models import Notification
from .notify import Notifier
from .store import Store

log = logging.getLogger(__name__)

DAY = 86400


def check_health(config: Config, store: Store, notifier: Notifier, now: int) -> None:
    """At most once a day, warn if most feeds are failing or nothing new has arrived."""
    if now - store.meta_float("last_health") < DAY:
        return
    last = store.recent_runs(24)
    message = None
    if len(last) >= 3 and all(
        r["news_total"] and r["news_ok"] < r["news_total"] / 2 for r in last[:3]
    ):
        message = "Most news feeds have failed for the last three runs. Check the Actions log."
    elif len(last) >= 24 and sum(r["items"] for r in last) == 0:
        message = "No new items from any feed for 12 hours. Feeds or the workflow may be broken."
    if message:
        store.set_meta("last_health", now)
        url = config.secrets.github_actions_url
        notifier.send(
            Notification(
                title="Cyber watch needs attention",
                message=message,
                priority=4,
                tags=("warning",),
                actions=(("Open Actions log", url),) if url else (),
            )
        )


class Heartbeat:
    """Pings a dead man's switch such as healthchecks.io.

    If runs stop (the scheduler breaks, the workflow fails or the code crashes), the service
    notices the missing pings and alerts you, which this code cannot do for itself.
    """

    def __init__(self, http: Http, url: str | None) -> None:
        self.http = http
        self.url = url.rstrip("/") if url else None

    def _ping(self, suffix: str = "", body: str = "") -> None:
        if not self.url:
            return
        try:
            self.http.post(
                self.url + suffix, data={"msg": body[:1000]} if body else None, timeout=10
            )
        except Exception as e:
            log.warning("heartbeat: %s", e)

    def success(self, summary: str = "") -> None:
        self._ping("", summary)

    def failure(self, error: str) -> None:
        self._ping("/fail", error)
