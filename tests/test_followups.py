"""Incident follow-ups: resolved, escalating, recovered and confirmed notices."""

from __future__ import annotations

from typing import Any

from cyber_watch.models import ProbeResult

from .conftest import World, titles

UK_OUTAGE = (
    "Virtual Machines - UK South",
    "Investigating - Customers in UK South may be unable to start virtual machines.",
)


def status_entry(world: World, title: str, body: str, minutes_ago: int, key: str) -> dict[str, Any]:
    entry = dict(world.entry(title, body, minutes_ago=minutes_ago))
    entry["id"] = key  # status pages keep one id per incident and update it in place
    return entry


def test_resolved_notice_with_duration(world: World) -> None:
    world.warm_up(16, 1)
    world.now = int(world.at(16, 2).timestamp())
    sent = world.run(
        world.at(16, 2),
        feeds={"Azure status": [status_entry(world, *UK_OUTAGE, minutes_ago=5, key="az-1")]},
    )
    assert titles(sent) == ["Azure: Virtual Machines - UK South"]

    world.now = int(world.at(16, 3, 30).timestamp())
    sent = world.run(
        world.at(16, 3, 30),
        feeds={
            "Azure status": [
                status_entry(
                    world,
                    "Virtual Machines - UK South",
                    "Resolved - This incident has been resolved.",
                    minutes_ago=0,
                    key="az-1",
                )
            ]
        },
    )
    assert titles(sent) == ["Resolved: Azure: Virtual Machines - UK South"]
    assert "Lasted about 1h 30m" in sent[0].message
    assert sent[0].priority == 2


def test_no_resolved_notice_without_an_alert(world: World) -> None:
    world.warm_up(16, 1)
    world.now = int(world.at(16, 2).timestamp())
    minor = ("Copilot - degraded performance", "Investigating - Copilot is slower than usual.")
    assert (
        world.run(
            world.at(16, 2),
            feeds={"GitHub status": [status_entry(world, *minor, minutes_ago=5, key="gh-1")]},
        )
        == []
    )
    world.now = int(world.at(16, 3).timestamp())
    assert (
        world.run(
            world.at(16, 3),
            feeds={
                "GitHub status": [
                    status_entry(
                        world,
                        minor[0],
                        "Resolved - This incident has been resolved.",
                        minutes_ago=0,
                        key="gh-1",
                    )
                ]
            },
        )
        == []
    )


def test_old_resolutions_do_not_close_new_incidents(world: World) -> None:
    world.warm_up(16, 1)
    world.now = int(world.at(16, 2).timestamp())
    world.run(
        world.at(16, 2),
        feeds={"Azure status": [status_entry(world, *UK_OUTAGE, minutes_ago=5, key="az-1")]},
    )
    stale = status_entry(
        world, "Earlier issue", "This incident has been resolved.", minutes_ago=600, key="az-0"
    )
    assert world.run(world.at(16, 2, 30), feeds={"Azure status": [stale]}) == []


def test_escalating_notice_when_coverage_grows(world: World) -> None:
    world.warm_up(16, 1)
    headline = "Leeds City Council hit by cyber attack, online services down"
    sent = world.run(
        world.at(16, 2),
        feeds={"UK news: cyber attacks": [world.news(headline, "BBC News", "www.bbc.co.uk")]},
    )
    assert titles(sent) == [headline]

    more = {
        "BleepingComputer": [world.entry("Leeds City Council cyber attack takes services down")],
        "The Record": [world.entry("Cyber attack on Leeds City Council disrupts services")],
        "Computer Weekly": [world.entry("Leeds City Council confirms cyber attack on services")],
    }
    sent = world.run(world.at(16, 2, 30), feeds=more)
    assert titles(sent) == [f"Escalating: {headline}"]
    assert "Now reported by 4 sources, up from 1" in sent[0].message

    # Only once
    sent = world.run(
        world.at(16, 3),
        feeds={"Infosecurity Magazine": [world.entry("Leeds City Council cyber attack update")]},
    )
    assert not any(t.startswith("Escalating") for t in titles(sent))


def test_recovered_after_service_check_alert(world: World) -> None:
    world.warm_up(16, 1)
    down = {"GOV.UK": ProbeResult(ok=False, reason="HTTP 503")}
    assert world.run(world.at(16, 2), probes=down) == []
    sent = world.run(world.at(16, 2, 30), probes=down)
    assert titles(sent) == ["Early warning: GOV.UK not responding (2 checks in a row)"]
    assert sent[0].priority == 5
    sent = world.run(world.at(16, 3))
    assert titles(sent) == ["Recovered: GOV.UK back to normal"]


def test_failed_alert_is_retried(world: World) -> None:
    world.warm_up(16, 1)
    world.notifier.fail = True
    headline = "NHS trust declares critical incident after ransomware attack"
    world.run(
        world.at(16, 2),
        feeds={"UK news: ransomware": [world.news(headline, "BBC News", "www.bbc.co.uk")]},
    )
    world.notifier.fail = False
    assert titles(world.run(world.at(16, 2, 30))) == [headline]
