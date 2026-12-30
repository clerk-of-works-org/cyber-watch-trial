"""End-to-end scenarios built from real alerts and headlines.

Each scenario's notifications are compared with a snapshot in tests/snapshots. The snapshots
were recorded from cyber_watch.py 3.x, so these tests prove the package behaves the same.
If you change alerting on purpose, regenerate a snapshot with:

    UPDATE_SNAPSHOTS=1 pytest tests/test_scenarios.py
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

from .conftest import World, as_payload, titles

SNAPSHOTS = Path(__file__).parent / "snapshots"


def check_snapshot(name: str, world: World) -> None:
    actual = [as_payload(n) for n in world.notifier.sent]
    path = SNAPSHOTS / f"{name}.json"
    if os.environ.get("UPDATE_SNAPSHOTS"):
        path.write_text(json.dumps(actual, indent=1, ensure_ascii=False) + "\n", "utf-8")
    expected = json.loads(path.read_text("utf-8"))
    assert actual == expected


def gmtime(world: World, seconds_ago: int) -> time.struct_time:
    return time.gmtime(world.now - seconds_ago)


def test_real_headlines(world: World) -> None:
    """Google News results from real screenshots: junk, foreign and takedown stories."""
    world.warm_up(14, 1)
    g = world.news
    world.run(
        world.at(14, 2),
        feeds={
            "UK news: cyber attacks": [
                g(
                    "What has been hit by a cyber attack? From Welsh police to major UK airports",
                    "Sky News",
                    "news.sky.com",
                ),
                g(
                    "Full cost of University of Nottingham cyber attack investigation revealed",
                    "Nottingham Post",
                    "www.nottinghampost.com",
                ),
                g(
                    "'It's a catastrophe': Moment blast rips through Serbia explosives factory",
                    "Daily Mail",
                    "www.dailymail.co.uk",
                ),
                g(
                    "Police search for missing Howard University dental student",
                    "WUSA9",
                    "www.wusa9.com",
                ),
                g(
                    "State Dept. of Education Holding Central NJ Roundtable on School Funding",
                    "TAPinto",
                    "www.tapinto.net",
                ),
                g(
                    "Curtin University Draws 45 Per Cent of 2027 First-Preference University "
                    "Applications in WA",
                    "Mirage News",
                    "www.miragenews.com",
                ),
                g(
                    "Police probe Andrew's links to dictator amid chilling Epstein 'dungeon' claim",
                    "Express",
                    "www.express.co.uk",
                ),
                g(
                    "The DWP service STILL offline after November cyber attack with no return date",
                    "Birmingham Live",
                    "www.birminghammail.co.uk",
                ),
                g(
                    "West Midlands Police target Akira ransomware gang behind £296m scam",
                    "Birmingham Live",
                    "www.birminghammail.co.uk",
                ),
            ],
            "UK news: data breaches": [
                g(
                    "University of Rochester faces more data breach lawsuits",
                    "Democrat & Chronicle",
                    "www.democratandchronicle.com",
                ),
                g(
                    "Angela Rayner hits back at JD Vance's criticisms of the NHS saying she "
                    "couldn't have afforded her son's medical care",
                    "Independent",
                    "www.independent.co.uk",
                ),
                g("STATE POLICE: A DEFINING MOMENT (11)", "Times Union", "www.timesunion.com"),
                g(
                    "ASIRT investigating after police shooting in Wetaskinwin",
                    "FortSaskOnline.com",
                    "fortsaskonline.com",
                ),
                g(
                    "Multinational operation disrupts Akira ransomware group, police say",
                    "Reuters",
                    "www.reuters.com",
                ),
            ],
            "UK news: ransomware": [
                g(
                    "Police and crime agency deal blow to ransomware network that targeted UK "
                    "businesses",
                    "Police Oracle",
                    "www.policeoracle.com",
                ),
                g(
                    "Police Seize Over 300 Servers and €3 Million in Akira Ransomware Crackdown",
                    "The Hacker News",
                    "thehackernews.com",
                ),
            ],
            "UK news: IT outages": [
                g(
                    "CHOP experiencing hospital-wide network outage; patient care impacted",
                    "PHL17.com",
                    "phl17.com",
                ),
                g(
                    "Hospital declares critical incident after IT outage",
                    "Manchester Evening News",
                    "www.manchestereveningnews.co.uk",
                ),
            ],
            "UK news: provider outages": [
                g(
                    "Microsoft 365 outage: Outlook and Teams down for thousands in UK",
                    "The Independent",
                    "www.independent.co.uk",
                ),
            ],
        },
    )
    world.run(world.at(14, 7, 5))
    check_snapshot("headlines", world)


def test_early_warning_confirmed(world: World) -> None:
    """NHS severity, a status page PIR, a foreign takedown, merging and a confirmed warning."""
    world.warm_up(15, 3)
    world.now = int(world.at(15, 4).timestamp())
    e, g = world.entry, world.news
    world.run(
        world.at(15, 4),
        feeds={
            "NHS England cyber alerts": [
                e(
                    "CC-1 - Active Exploitation of CVE-2026-9 in F5 BIG-IP",
                    "Severity: Medium remote code execution",
                    tags=[{"term": "Medium"}],
                ),
                e("CC-2 - Critical Vulnerability in Cisco IOS XE", tags=[{"term": "High"}]),
            ],
            "Azure status": [
                e("Post Incident Review (PIR) - Front Door", "Summary of Impact: between...")
            ],
            "GitHub status": [
                e(
                    "Incident with Actions",
                    "Dec 15, 04:00 UTC Resolved - This incident has been resolved.",
                )
            ],
            "UK news: ransomware": [
                g(
                    "German Police Seize Chaos Ransomware Sites",
                    "ShiftDelete.Net",
                    "shiftdelete.net",
                ),
                g(
                    "Anytown Council hit by cyber attack, residents warned services down",
                    "BBC News",
                    "www.bbc.co.uk",
                ),
                g(
                    "Cyber attack on Anytown Borough Council leaves residents unable to access "
                    "services",
                    "Northern Echo",
                    "www.thenorthernecho.co.uk",
                ),
            ],
        },
        social=[
            world.post("Is Azure down for anyone?"),
            world.post("azure outage UK South"),
            world.post("azure portal not working"),
        ],
    )
    world.run(
        world.at(15, 4, 30),
        feeds={
            "Azure status": [
                e(
                    "Multiple services impacted in multiple regions",
                    "Customers in UK South may experience failures",
                )
            ]
        },
    )
    check_snapshot("early_warning", world)


def test_shared_news_is_not_an_outage(world: World) -> None:
    """Shared articles and retrospective stories must not look like live outages."""
    world.warm_up(15, 9)
    ars = (
        "\U0001f4f0 **Microsoft cloud reliability woes continue with 11-hour Azure outage**\n\n"
        "Tooling and permissions issues led to a delay in automated recovery.\n\n"
        "\U0001f4f0 Source: Ars Technica"
    )
    sent = world.run(
        world.at(15, 10),
        feeds={
            "UK news: provider outages": [
                world.news(
                    "Nearly 300 IndiGo flights cancelled after Microsoft outage: Here's what DGCA's IT "
                    "outage advisory requires airlines to do",
                    "News24Online",
                    "news24online.com",
                    hours_ago=1,
                )
            ]
        },
        social=[
            world.post(ars),
            world.post(ars.replace("Tooling", "Again: tooling")),
            world.post(
                "Microsoft cloud reliability woes continue with 11-hour Azure outage "
                "https://arstechnica.com/x"
            ),
        ],
    )
    assert sent == []
    world.now = int(world.at(15, 10, 30).timestamp())
    sent = world.run(
        world.at(15, 10, 30),
        feeds={
            "UK news: provider outages": [
                world.news(
                    "Microsoft 365 outage: Outlook and Teams down for thousands in UK",
                    "The Independent",
                    "www.independent.co.uk",
                    hours_ago=1,
                ),
                world.news(
                    "AWS outage report finds root cause was DNS error",
                    "The Register",
                    "www.theregister.com",
                    hours_ago=1,
                ),
                world.news(
                    "Cloudflare outage yesterday hit websites",
                    "BBC News",
                    "www.bbc.co.uk",
                    hours_ago=20,
                ),
            ]
        },
        social=[
            world.post("Is Azure down for anyone? Portal won't load"),
            world.post("azure portal not working here in UK South"),
            world.post("Azure having issues again, deployments failing"),
            world.post("Azure outage yesterday was rough"),
        ],
    )
    assert titles(sent) == [
        "Microsoft 365 outage: Outlook and Teams down for thousands in UK",
        "Early warning: Azure: 3 people reporting problems in the last hour",
    ]
    check_snapshot("shared_news", world)


def test_burst_and_digest(world: World) -> None:
    """A burst of urgent stories: five alerts, one combined alert, then a tidy digest."""
    world.warm_up(15, 1)
    g, e = world.news, world.entry
    world.run(
        world.at(15, 2),
        feeds={
            "UK news: cyber attacks": [
                g(
                    "The DWP service STILL offline after November cyber attack with no return "
                    "date for claimants",
                    "Birmingham Live",
                    "www.birminghammail.co.uk",
                ),
                g(
                    "What has been hit by a cyber attack? From Welsh police to major UK airports",
                    "Sky News",
                    "news.sky.com",
                ),
                g(
                    "Full cost of University of Nottingham cyber attack investigation revealed",
                    "Nottingham Post",
                    "www.nottinghampost.com",
                ),
                g(
                    "Leeds City Council hit by cyber attack, online services down",
                    "BBC News",
                    "www.bbc.co.uk",
                ),
                g(
                    "Kent school trust closes schools after ransomware attack",
                    "Kent Online",
                    "www.kentonline.co.uk",
                ),
                g(
                    "NHS Grampian declares major incident after cyber attack disrupts appointments",
                    "The Herald",
                    "www.heraldscotland.com",
                ),
                g(
                    "Glasgow City Council cyber attack: parking and council tax payments offline",
                    "Glasgow Times",
                    "www.glasgowtimes.co.uk",
                ),
                g(
                    "Cardiff University investigating cyber attack on student systems",
                    "WalesOnline",
                    "www.walesonline.co.uk",
                ),
                g(
                    "West Midlands Police target Akira ransomware gang behind £296m scam",
                    "Birmingham Live",
                    "www.birminghammail.co.uk",
                ),
            ],
            "UK news: IT outages": [
                g(
                    "Hospital declares critical incident after IT outage",
                    "Manchester Evening News",
                    "www.manchestereveningnews.co.uk",
                ),
                g(
                    "Police 999 system outage in Devon and Cornwall, public told to use 101",
                    "Devon Live",
                    "www.devonlive.com",
                ),
            ],
            "UK news: ransomware": [
                g(
                    "Police and crime agency deal blow to ransomware network that targeted UK "
                    "businesses",
                    "Police Oracle",
                    "www.policeoracle.com",
                ),
                g(
                    "Akira ransomware: 300 servers seized as police swoop on gang",
                    "The Independent",
                    "www.independent.co.uk",
                ),
            ],
            "UK news: data breaches": [
                g(
                    "Sheffield council data breach exposes residents' details",
                    "The Star",
                    "www.thestar.co.uk",
                ),
            ],
            "BleepingComputer": [
                e(
                    f"Critical {vendor} flaw lets attackers bypass authentication CVE-2026-{1000 + i}"
                )
                for i, vendor in enumerate(
                    [
                        "Ivanti",
                        "Citrix",
                        "SonicWall",
                        "Fortinet",
                        "Zyxel",
                        "Atlassian",
                        "Jenkins",
                        "Grafana",
                    ]
                )
            ]
            + [
                e("New phishing kit targets Microsoft 365 users"),
                e("Ransomware gang claims attack on US retailer"),
            ],
        },
    )
    world.run(world.at(15, 7, 7))
    sent = world.notifier.sent
    assert len([n for n in sent if not n.title.startswith(("Morning", "4 more"))]) == 5
    assert any(n.title == "4 more urgent items" for n in sent)
    check_snapshot("burst", world)


def test_core_provider_outages(world: World) -> None:
    """Big incidents at core providers alert wherever they are; small ones stay quiet."""
    world.warm_up(16, 1)

    def status(title: str, body: str) -> dict[str, Any]:
        return dict(world.entry(title, body, minutes_ago=10))

    world.now = int(world.at(16, 2).timestamp())
    sent = world.run(
        world.at(16, 2),
        feeds={
            "AWS status": [
                status(
                    "Increased Error Rates and Latencies",
                    "We are investigating increased error rates and latencies for multiple AWS "
                    "services in the US-EAST-1 Region, including DynamoDB.",
                )
            ],
            "Azure status": [
                status(
                    "Azure Front Door - Connectivity issues",
                    "Starting at 15:45 UTC customers may experience timeouts accessing Azure Front "
                    "Door and Entra ID.",
                )
            ],
            "Google Cloud status": [
                status(
                    "Multiple GCP products are experiencing service issues",
                    "We are investigating elevated error rates with IAM affecting multiple products "
                    "globally.",
                )
            ],
            "Cloudflare status": [
                status(
                    "Cloudflare global network experiencing issues",
                    "We are investigating widespread elevated 5xx errors across the global network.",
                )
            ],
            "UK news: provider outages": [
                world.news(
                    "AWS outage takes down Snapchat, Fortnite and Ring doorbells",
                    "CNN",
                    "edition.cnn.com",
                    hours_ago=0.5,
                ),
                world.news(
                    "CrowdStrike update crashes Windows machines worldwide with blue screen",
                    "AP News",
                    "apnews.com",
                    hours_ago=0.5,
                ),
            ],
        },
    )
    assert len(sent) == 5

    world.now = int(world.at(16, 3).timestamp())
    sent = world.run(
        world.at(16, 3),
        feeds={
            "AWS status": [
                status(
                    "Increased API Error Rates",
                    "We are investigating increased API error rates for Amazon Connect in the "
                    "AP-SOUTHEAST-2 Region.",
                )
            ],
            "Cloudflare status": [
                status(
                    "Network performance issues in Lagos, Nigeria - (LOS)",
                    "We are investigating network performance issues in Lagos.",
                )
            ],
            "Google Cloud status": [
                status(
                    "Cloud Run: Elevated latency in asia-northeast1",
                    "We are investigating elevated latency for Cloud Run in asia-northeast1.",
                )
            ],
            "GitHub status": [
                status(
                    "Incident with Copilot",
                    "We are investigating degraded performance for Copilot.",
                )
            ],
        },
    )
    assert sent == []

    world.now = int(world.at(16, 4).timestamp())
    sent = world.run(
        world.at(16, 4),
        feeds={
            "Azure status": [
                status(
                    "Post Incident Review (PIR) - Azure Front Door - Connectivity issues",
                    "What happened? Between 15:45 and 19:43 UTC...",
                )
            ],
            "UK news: provider outages": [
                world.news(
                    "Microsoft explains 11-hour Azure outage was caused by a configuration change",
                    "The Register",
                    "www.theregister.com",
                    hours_ago=0.5,
                )
            ],
        },
    )
    assert sent == []
    world.run(world.at(16, 7, 7))
    check_snapshot("core_providers", world)


@pytest.mark.parametrize(
    "name", ["headlines", "early_warning", "shared_news", "burst", "core_providers"]
)
def test_snapshots_are_valid_json(name: str) -> None:
    assert isinstance(json.loads((SNAPSHOTS / f"{name}.json").read_text("utf-8")), list)
