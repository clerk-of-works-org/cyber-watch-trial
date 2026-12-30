"""Unit tests for the classification rules."""

from __future__ import annotations

import pytest

from cyber_watch import rules
from cyber_watch.text import clean, duration, names, short, tokens


class TestScore:
    def test_uk_public_sector_scores_highest(self) -> None:
        total, uk, pub = rules.score("NHS trust hit by ransomware attack")
        assert (uk, pub) == (True, True)
        assert total == 3 + 4  # ransomware + public sector

    def test_ambiguous_public_terms_need_a_uk_link(self) -> None:
        assert rules.score("Council hit by cyber attack")[2] is False
        assert rules.score("Leeds council hit by cyber attack")[2] is True

    def test_another_country_blocks_ambiguous_terms(self) -> None:
        _, _, pub = rules.score("German police in Manchester-style cyber attack response")
        assert pub is False

    def test_watchlist_and_cve_boost(self) -> None:
        plain, _, _ = rules.score("Flaw in router")
        boosted, _, _ = rules.score("Flaw in Cisco router CVE-2026-1234", watchlist=("cisco",))
        assert boosted - plain == 4

    def test_enforcement_news_is_lowered(self) -> None:
        total, _, _ = rules.score("Police seize ransomware servers")
        assert total == 3 - 2


class TestResilience:
    @pytest.mark.parametrize(
        ("dep", "text"),
        [
            ("aws", "increased error rates in US-EAST-1 affecting DynamoDB and EC2"),
            ("azure", "Azure Front Door connectivity issues"),
            ("cloudflare", "elevated errors across the global network"),
            ("crowdstrike", "Falcon sensor content update causing blue screen"),
        ],
    )
    def test_core_provider_incidents_matter_anywhere(self, dep: str, text: str) -> None:
        assert rules.core_critical(dep, text)

    def test_minor_regional_blip_does_not(self) -> None:
        assert not rules.core_critical("aws", "Amazon Connect API errors in AP-SOUTHEAST-2")

    def test_status_update_saying_resolved_scores_zero(self) -> None:
        body = "Resolved - This incident has been resolved."
        assert (
            rules.resilience_score(
                "Incident with Actions", body, status_source=True, uk_source=False, dep="github"
            )
            == 0
        )

    def test_planned_maintenance_scores_zero(self) -> None:
        assert (
            rules.resilience_score(
                "Scheduled maintenance: Outlook",
                "",
                status_source=True,
                uk_source=False,
                dep="m365",
            )
            == 0
        )

    def test_uk_region_outage_scores_high(self) -> None:
        total = rules.resilience_score(
            "Virtual Machines unavailable",
            "Customers in UK South cannot start VMs",
            status_source=True,
            uk_source=False,
            dep="azure",
        )
        assert total >= 6

    @pytest.mark.parametrize(
        "title",
        ["[RESOLVED] Increased error rates", "Resolved: Teams sign-in problems"],
    )
    def test_resolution_titles(self, title: str) -> None:
        assert rules.is_resolution(title, "")

    def test_post_incident_review_is_not_a_resolution(self) -> None:
        assert not rules.is_resolution("Post Incident Review (PIR) - Front Door", "")

    def test_hmrc_wording_counts_as_an_outage(self) -> None:
        assert rules.RES_OUTAGE.search(
            "We are currently experiencing some technical difficulties with a number of services"
        )


class TestDependencies:
    def test_providers_are_recognised(self) -> None:
        assert rules.dep_of("Outlook is down again") == "m365"
        assert rules.dep_of("Gmail outage") == "gcp"
        assert rules.dep_of("Nothing to see") == ""

    def test_infrastructure_only_when_asked(self) -> None:
        assert rules.dep_of("Power cut hits thousands") == ""
        assert rules.dep_of("Power cut hits thousands", infrastructure=True) == "power"
        assert rules.dep_of("Air traffic control failure", infrastructure=True) == "nats"


class TestSocial:
    @pytest.mark.parametrize(
        "text", ["Is Azure down for anyone?", "azure portal not working", "Okta outage"]
    )
    def test_first_hand_reports(self, text: str) -> None:
        assert rules.first_hand_dep(text)

    @pytest.mark.parametrize(
        "text",
        [
            "Microsoft cloud woes continue with 11-hour Azure outage https://example.org",
            "Azure outage yesterday was rough",
            "\U0001f4f0 **Azure outage** Source: Ars Technica",
            "Azure is down? No, it is resolved now",
        ],
    )
    def test_news_and_old_outages_are_not_reports(self, text: str) -> None:
        assert rules.first_hand_dep(text) == ""


class TestText:
    def test_clean_strips_html_and_repeats(self) -> None:
        para = "A long paragraph that the feed repeats twice for no reason at all. "
        assert clean(f"<p>{para}{para}</p>&nbsp;") == para.strip()

    def test_names_ignore_title_case_headlines(self) -> None:
        assert "akira" in names("Police target Akira ransomware gang")
        assert names("Police Target Ransomware Gang In Leeds") == set()
        assert "blacksuit" in names("Police Target BlackSuit Ransomware Gang")

    def test_tokens_drop_stop_words_and_cves(self) -> None:
        assert tokens("Critical Fortinet flaw CVE-2026-1234 exploited") == {"fortinet"}

    def test_short_cuts_on_a_word(self) -> None:
        assert short("one two three four", 10) == "one two…"

    @pytest.mark.parametrize(
        ("seconds", "text"),
        [(45 * 60, "45m"), (3 * 3600 + 58 * 60, "3h 58m"), (7200, "2h"), (26 * 3600, "1d 2h")],
    )
    def test_duration(self, seconds: int, text: str) -> None:
        assert duration(seconds) == text
