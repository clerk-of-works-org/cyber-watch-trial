"""Fetching every source in parallel. Network only: no database work happens here."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from functools import partial
from typing import Any

from ..config import Config
from ..http import Http
from ..models import Fetched
from .apis import fetch_breaches, fetch_kev, fetch_radar_outages, fetch_ransomware_claims
from .feeds import fetch_feed, fetch_govuk_pages
from .probes import run_probe
from .social import Bluesky, Reddit, fetch_hacker_news, fetch_mastodon

MAX_WORKERS = 40

__all__ = ["fetch_all"]


def fetch_all(config: Config, http: Http, now: int) -> Fetched:
    secrets, social, limits = config.secrets, config.social, config.thresholds
    reddit = Reddit(http, secrets)
    bluesky = Bluesky(http, secrets)
    max_age = limits.max_age_hours

    jobs: dict[tuple[str, str], Callable[[], Any]] = {}
    for feed in config.feeds:
        jobs["feed", feed.name] = partial(fetch_feed, http, feed.name, feed.url)
    for pages in config.govuk_pages:
        jobs["feed", pages.name] = partial(fetch_govuk_pages, http, pages)
    if reddit.enabled:
        for sub in social.subreddits:
            jobs["feed", f"r/{sub}"] = partial(reddit.fetch, sub)
    jobs["feed", "Hacker News"] = lambda: fetch_hacker_news(http, social.hacker_news_queries, now)
    jobs["social", "Bluesky"] = lambda: bluesky.fetch(social.bluesky_queries)
    jobs["social", "Mastodon"] = lambda: fetch_mastodon(http, social)
    jobs["kev", "CISA KEV"] = lambda: fetch_kev(http)
    jobs["items", "Ransomware claims"] = lambda: fetch_ransomware_claims(http, now, max_age)
    jobs["items", "Have I Been Pwned"] = lambda: fetch_breaches(http, now, max_age)
    jobs["items", "Cloudflare Radar"] = lambda: fetch_radar_outages(
        http, secrets.cloudflare_api_token
    )
    for probe in config.probes:
        jobs["probe", probe.name] = partial(run_probe, http, probe.url, limits.slow_seconds)

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures: dict[tuple[str, str], Future[Any]] = {
            key: pool.submit(job) for key, job in jobs.items()
        }
        results = {key: future.result() for key, future in futures.items()}

    fetched = Fetched(kev=results.pop(("kev", "CISA KEV")))
    for (kind, name), value in results.items():
        if kind == "feed":
            fetched.feeds[name] = value
        elif kind == "social":
            fetched.social[name] = value
        elif kind == "items":
            fetched.items[name] = value
        elif kind == "probe":
            fetched.probes[name] = value
    return fetched
