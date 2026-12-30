"""New sources and plumbing: GOV.UK pages, infrastructure news, mute list, ntfy, heartbeat."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from cyber_watch.config import GovukPages
from cyber_watch.health import Heartbeat
from cyber_watch.models import Notification
from cyber_watch.notify import NtfyNotifier
from cyber_watch.sources.feeds import fetch_govuk_pages

from .conftest import World, titles


class FakeResponse:
    def __init__(self, data: Any = None, status_code: int = 200) -> None:
        self._data = data
        self.status_code = status_code

    def json(self) -> Any:
        return self._data


class FakeHttp:
    def __init__(self, pages: dict[str, Any] | None = None, status_code: int = 200) -> None:
        self.pages = pages or {}
        self.status_code = status_code
        self.posts: list[tuple[str, Any]] = []

    def get(self, url: str, **_: Any) -> FakeResponse:
        if url not in self.pages:
            raise ConnectionError(url)
        return FakeResponse(self.pages[url])

    def post(self, url: str, **kwargs: Any) -> FakeResponse:
        self.posts.append((url, kwargs.get("json") or kwargs.get("data")))
        return FakeResponse(status_code=self.status_code)


HMRC_PAGE = "guidance/find-out-which-hmrc-services-are-experiencing-issues"


def hmrc_api(notes: list[tuple[str, str]]) -> dict[str, Any]:
    return {
        f"https://www.gov.uk/api/content/{HMRC_PAGE}": {
            "title": "Find out which HMRC services are experiencing issues",
            "web_url": f"https://www.gov.uk/{HMRC_PAGE}",
            "details": {"change_history": [{"public_timestamp": t, "note": n} for t, n in notes]},
        }
    }


def test_govuk_change_notes_become_entries() -> None:
    http = FakeHttp(
        hmrc_api(
            [
                ("2026-12-01T09:00:00Z", "First published."),
                ("2026-12-16T09:00:00Z", "Self Assessment issue added."),
            ]
        )
    )
    entries = fetch_govuk_pages(http, GovukPages("HMRC service availability", (HMRC_PAGE,), "hmrc"))  # type: ignore[arg-type]
    assert entries is not None
    assert [e["title"] for e in entries] == ["Self Assessment issue added.", "First published."]
    assert entries[0]["summary"] == ""  # the page title would read as an outage


def test_govuk_failure_is_reported() -> None:
    pages = GovukPages("HMRC service availability", (HMRC_PAGE,), "hmrc")
    assert fetch_govuk_pages(FakeHttp(), pages) is None  # type: ignore[arg-type]


def test_hmrc_issue_alerts_then_resolves(world: World) -> None:
    world.warm_up(16, 1)
    world.now = int(world.at(16, 4).timestamp())
    issue = world.entry(
        "We are currently experiencing some technical difficulties with a number of services.",
        minutes_ago=10,
    )
    sent = world.run(world.at(16, 4), feeds={"HMRC service availability": [issue]})
    assert len(sent) == 1
    assert sent[0].title.startswith("HMRC: We are currently experiencing")
    assert "classical_building" in sent[0].tags
    world.now = int(world.at(16, 6).timestamp())
    fixed = world.entry("Issue resolved.", minutes_ago=0)
    sent = world.run(world.at(16, 6), feeds={"HMRC service availability": [fixed]})
    assert titles(sent)[0].startswith("Resolved: HMRC")


def test_hmrc_planned_downtime_is_quiet(world: World) -> None:
    world.warm_up(16, 1)
    planned = world.entry("Planned downtime for multiple services between 10pm on Friday")
    assert world.run(world.at(16, 4), feeds={"HMRC service availability": [planned]}) == []


@pytest.mark.parametrize(
    ("headline", "urgent"),
    [
        ("Power cut hits thousands of homes across the North East", True),
        ("Nationwide card payment glitch leaves shoppers unable to pay", True),
        ("Power cut affects 300 homes in Hexham", False),
        ("Air traffic control failure: what caused it and lessons learned", False),
    ],
)
def test_critical_services_search(world: World, headline: str, urgent: bool) -> None:
    world.warm_up(16, 1)
    sent = world.run(
        world.at(16, 2),
        feeds={"UK news: critical services": [world.news(headline, "BBC News", "www.bbc.co.uk")]},
    )
    assert titles(sent) == ([headline] if urgent else [])


def test_mute_list(world: World) -> None:
    world.config = replace(world.config, alerts=replace(world.config.alerts, mute=("anytown",)))
    world.warm_up(16, 1)
    sent = world.run(
        world.at(16, 2),
        feeds={
            "UK news: cyber attacks": [
                world.news("Anytown Council hit by cyber attack", "BBC News", "www.bbc.co.uk")
            ]
        },
    )
    assert sent == []


class TestNtfy:
    def test_payload_limits_buttons_and_lengths(self) -> None:
        notifier = NtfyNotifier(FakeHttp(), "https://ntfy.sh/", "topic")  # type: ignore[arg-type]
        payload = notifier.payload(
            Notification(
                title="t" * 300,
                message="m",
                priority=5,
                tags=("warning",),
                click="https://a",
                actions=(
                    ("A", "https://a"),
                    ("B", ""),
                    ("C", "https://c"),
                    ("D", "https://d"),
                    ("E", "https://e"),
                ),
            )
        )
        assert len(payload["title"]) == 250
        assert [a["label"] for a in payload["actions"]] == ["A", "C", "D"]
        assert payload["click"] == "https://a"

    def test_retries_then_reports_failure(self) -> None:
        http = FakeHttp(status_code=500)
        notifier = NtfyNotifier(http, "https://ntfy.sh", "topic", retry_delay=0)  # type: ignore[arg-type]
        assert notifier.send(Notification(title="x", message="y")) is False
        assert len(http.posts) == 2


class TestHeartbeat:
    def test_success_and_failure_pings(self) -> None:
        http = FakeHttp()
        beat = Heartbeat(http, "https://hc-ping.com/uuid/")  # type: ignore[arg-type]
        beat.success("Checked 3 new items")
        beat.failure("ValueError: boom")
        assert [url for url, _ in http.posts] == [
            "https://hc-ping.com/uuid",
            "https://hc-ping.com/uuid/fail",
        ]

    def test_no_url_means_no_ping(self) -> None:
        http = FakeHttp()
        Heartbeat(http, None).success()  # type: ignore[arg-type]
        assert http.posts == []
