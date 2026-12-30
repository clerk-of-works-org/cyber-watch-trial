"""The morning digest: sent every day, even on a quiet night, so silence means trouble."""

from __future__ import annotations

from datetime import datetime

from .config import Config
from .formatting import display_sources
from .models import Notification, Story
from .notify import Notifier
from .rules import ENFORCEMENT, NEWSY
from .store import Store
from .text import plural, short

DAY = 86400
RUNS_PER_WEEK = 336  # every 30 minutes

SECTIONS = (
    "UK PUBLIC SECTOR: INCIDENTS",
    "UK PUBLIC SECTOR: OTHER NEWS",
    "OUTAGES",
    "VULNERABILITIES",
    "OTHER",
)


def section(story: Story) -> int:
    if story.pub:
        return 1 if (ENFORCEMENT.search(story.title) or NEWSY.search(story.title)) else 0
    if story.kind == "resilience":
        return 2
    return 3 if (story.kev or story.cves) else 4


def health_line(store: Store, now: int, now_dt: datetime) -> str:
    since = store.meta_float("last_digest_ts", now - DAY)
    totals = store.run_totals(since)
    failing = [n for n in (store.meta("failing") or "").split(", ") if n]
    status = f"failing: {', '.join(failing)}" if failing else "all sources OK"
    lines = [
        f"{totals['n']} runs · {totals['i']} items checked · {totals['a']} urgent alerts · {status}"
    ]
    if now_dt.weekday() == 0:
        week = store.run_totals(now - 7 * DAY)
        lines.append(
            f"This week: {week['n']} runs (about {RUNS_PER_WEEK} expected) · "
            f"{week['a']} urgent alerts"
        )
    return "\n".join(lines)


def maybe_send_digest(config: Config, store: Store, notifier: Notifier, now_dt: datetime) -> bool:
    """Send the digest if it is due. Returns True if it was sent."""
    today = now_dt.date().isoformat()
    now = int(now_dt.timestamp())
    if now_dt.hour < config.alerts.digest_hour or store.meta("last_digest") == today:
        return False
    rows = store.stories_with_status("queued")
    by_section = sorted(rows, key=lambda s: (section(s), -s.effective))
    # Incidents first, then the strongest of the rest, shown in section order
    chosen = sorted(by_section, key=lambda s: (section(s) > 1, -s.effective))
    shown = sorted(chosen[: config.alerts.digest_max], key=lambda s: (section(s), -s.effective))
    hidden = len(rows) - len(shown)

    lines: list[str] = []
    last = None
    for i, story in enumerate(shown, 1):
        sec = section(story)
        if sec != last:
            if lines:
                lines.append("")
            lines.append(SECTIONS[sec])
            last = sec
        lines.append(f"{i}. {short(story.title, 100)}")
        resolved = " · resolved" if story.resolved_at else ""
        lines.append(f"   {display_sources(story, config.search_names, 2)}{resolved}")
    if hidden:
        lines += ["", f"{plural(hidden, 'lower-priority item')} not shown."]

    footer = health_line(store, now, now_dt)
    incidents = sum(1 for s in shown if section(s) == 0)
    if shown:
        title = f"Morning digest: {plural(len(shown), 'item')}"
        if incidents:
            title += f", {plural(incidents, 'UK public sector incident')}"
        body = "\n".join(lines) + "\n\n" + footer
        priority = 3
    else:
        title = "Morning digest: quiet night"
        body = "Nothing new worth flagging since yesterday's digest.\n\n" + footer
        priority = 2
    buttons = [(f"Open {i}", s.link) for i, s in enumerate(shown[:3], 1)]
    actions_url = config.secrets.github_actions_url
    if len(buttons) < 3 and actions_url and "failing" in footer:
        buttons.append(("Open Actions log", actions_url))
    notification = Notification(
        title=title, message=body, priority=priority, tags=("newspaper",), actions=tuple(buttons)
    )
    if not notifier.send(notification):
        return False  # try again next run
    store.set_meta("last_digest", today)
    store.set_meta("last_digest_ts", now)
    store.set_status((s.id for s in shown), "digested")
    # Leftovers are dropped, not carried over, so the digest never builds a backlog
    shown_ids = {s.id for s in shown}
    store.set_status((s.id for s in rows if s.id not in shown_ids), "expired")
    return True
