"""Urgent alerts and their follow-ups: confirmed, escalating, resolved and recovered."""

from __future__ import annotations

from collections.abc import Iterable

from .config import Config
from .formatting import alert_tags, display_sources, early_warning, publisher
from .models import Notification, Resolution, Story
from .notify import Notifier
from .store import Store
from .stories import Confirmation, Level, level
from .summary import Summariser
from .text import duration, short

HOUR = 3600
RETRY_WINDOW = 6 * HOUR
RESOLVE_WINDOW = 48 * HOUR
CLOCK_SKEW = HOUR  # a resolution may be timestamped a little before we first saw the incident
BODY_PREVIEW = 250


class Alerter:
    def __init__(
        self, config: Config, store: Store, notifier: Notifier, now: int, summarise: Summariser
    ) -> None:
        self.config = config
        self.store = store
        self.notifier = notifier
        self.now = now
        self.summarise = summarise
        self.limits = config.thresholds
        self.watchlist = config.alerts.watchlist
        self.searches = config.search_names

    def _sources(self, story: Story, limit: int = 3) -> str:
        return display_sources(story, self.searches, limit)

    # ---------- urgent alerts ----------

    def send_urgent(self, touched: Iterable[int]) -> int:
        """Alert on urgent stories; queue digest ones. Returns how many were urgent."""
        retry = {s.id for s in self.store.stories_with_status("retry", self.now - RETRY_WINDOW)}
        urgent: list[Story] = []
        for story_id in sorted(set(touched) | retry):
            story = self.store.story(story_id)
            lv = level(story, self.limits)
            if (lv is Level.URGENT or story.status == "retry") and story.status != "alerted":
                urgent.append(story)
            elif lv is Level.DIGEST and story.status == "ignored":
                self.store.set_status([story.id], "queued")
        urgent.sort(key=lambda s: (s.pub, s.effective), reverse=True)
        max_alerts = self.config.alerts.max_alerts
        for story in urgent[:max_alerts]:
            self._mark(story, self.notifier.send(self._alert(story)))
        self._send_overflow(urgent[max_alerts:])
        return len(urgent)

    def _alert(self, story: Story) -> Notification:
        lines = []
        if short(story.title) != story.title:
            lines.append(story.title)  # the full headline, since the title is shortened
        summary = self.summarise(story.title, story.body)
        text = summary or ("" if publisher(story) else story.body[:BODY_PREVIEW])
        if text and text.strip() != story.title.strip():
            lines.append(text)
        label = "Sources: " if len(story.sources) > 1 else "Source: "
        lines.append(label + self._sources(story))
        actions = [("Open story", story.link)]
        cves = sorted(story.cves)
        if cves:
            nvd = f"https://nvd.nist.gov/vuln/detail/{cves[0]}"
            if nvd != story.link:
                actions.append(("NVD entry", nvd))
        prefix = "Early warning: " if early_warning(story) else ""
        return Notification(
            title=prefix + short(story.title),
            message="\n\n".join(lines),
            priority=5 if story.pub or story.effective >= 10 else 4,
            tags=alert_tags(story, self.watchlist),
            click=story.link,
            actions=tuple(actions),
        )

    def _mark(self, story: Story, sent: bool) -> None:
        if sent:
            self.store.mark_alerted(story, self.now)
        else:
            self.store.set_status([story.id], "retry")

    def _send_overflow(self, extra: list[Story]) -> None:
        """A burst arrives as one more alert now, rather than waiting for the morning digest."""
        if not extra:
            return
        body = "\n".join(
            f"{i}. {short(s.title, 100)}\n   {self._sources(s, 2)}" for i, s in enumerate(extra, 1)
        )
        sent = self.notifier.send(
            Notification(
                title=f"{len(extra)} more urgent item{'s' if len(extra) > 1 else ''}",
                message=body,
                priority=4,
                tags=("rotating_light",),
                click=extra[0].link,
                actions=tuple((f"Open {i}", s.link) for i, s in enumerate(extra[:3], 1)),
            )
        )
        for story in extra:
            self._mark(story, sent)

    # ---------- follow-ups ----------

    def send_confirmations(self, confirmations: Iterable[Confirmation]) -> None:
        for c in confirmations:
            story = self.store.story(c.story_id)
            self.notifier.send(
                Notification(
                    title="Confirmed: " + short(c.title),
                    message=f"Officially confirmed by {c.source}, after the early warning.\n\n"
                    f"Sources: {self._sources(story)}",
                    priority=4,
                    tags=("rotating_light", "cloud"),
                    click=c.link,
                    actions=(("Open update", c.link), ("Early warning", story.link)),
                )
            )
            self.store.update(story.id, link=c.link)

    def send_escalations(self, touched: Iterable[int]) -> None:
        """One notice when an alerted story spreads to many more sources."""
        minimum = self.limits.escalate_sources
        for story_id in sorted(set(touched)):
            story = self.store.story(story_id)
            count = len(story.sources)
            if (
                story.status != "alerted"
                or story.escalated
                or story.resolved_at
                or story.alerted_at == self.now
                or count < minimum
                or count < story.alert_sources + 2
            ):
                continue
            sent = self.notifier.send(
                Notification(
                    title="Escalating: " + short(story.title),
                    message=f"Now reported by {count} sources, up from {story.alert_sources} "
                    f"when you were alerted.\n\nSources: {self._sources(story, 4)}",
                    priority=4,
                    tags=("chart_with_upwards_trend",),
                    click=story.link,
                    actions=(("Open story", story.link),),
                )
            )
            if sent:
                self.store.update(story.id, escalated=1)

    def send_resolutions(self, resolutions: Iterable[Resolution]) -> None:
        """Tell you when a provider says an outage you were alerted to is over."""
        open_outages = [
            s
            for s in self.store.stories_since(self.now - RESOLVE_WINDOW)
            if s.kind == "resilience" and s.dep and not s.resolved_at
        ]
        for done in sorted(resolutions, key=lambda r: r.when):
            match = next(
                (
                    s
                    for s in open_outages
                    if s.dep == done.dep and done.when >= s.created - CLOCK_SKEW
                ),
                None,
            )
            if match is None:
                continue
            open_outages.remove(match)
            self.store.update(match.id, resolved_at=done.when)
            if match.status != "alerted":
                continue  # only follow up on what you were alerted to
            lasted = duration(max(0, done.when - match.created))
            self.notifier.send(
                Notification(
                    title=f"Resolved: {short(match.title)}",
                    message=f"{done.source} says it is resolved: {done.title}\n\n"
                    f"Lasted about {lasted} from the first report.",
                    priority=2,
                    tags=("white_check_mark",),
                    click=done.link or match.link,
                    actions=(("Open update", done.link),),
                )
            )

    def send_recovered(self, names: Iterable[str]) -> None:
        for name in names:
            self.notifier.send(
                Notification(
                    title=f"Recovered: {name} back to normal",
                    message="Checks are passing again.",
                    priority=2,
                    tags=("white_check_mark",),
                )
            )
