"""Configuration: settings and sources from TOML files, secrets from the environment."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast
from zoneinfo import ZoneInfo

FeedKind = Literal["news", "advisory", "search", "status"]
FEED_KINDS: frozenset[str] = frozenset({"news", "advisory", "search", "status"})


class ConfigError(ValueError):
    """Raised when a configuration file is missing a value or has the wrong type."""


@dataclass(frozen=True)
class Thresholds:
    min_score: int = 4
    global_min: int = 6
    urgent_min: int = 9
    pub_urgent: int = 7
    uk_outage_urgent: int = 6
    social_min: int = 3
    social_urgent: int = 5
    slow_seconds: float = 5.0
    max_age_hours: int = 48
    escalate_sources: int = 4


@dataclass(frozen=True)
class AlertSettings:
    watchlist: tuple[str, ...] = ()
    mute: tuple[str, ...] = ()
    max_alerts: int = 5
    digest_max: int = 15
    digest_hour: int = 7
    timezone: str = "Europe/London"

    @property
    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.timezone)


@dataclass(frozen=True)
class FeedSource:
    name: str
    url: str
    kind: FeedKind
    vendor: str = ""
    uk: bool = False
    public: bool = False
    dep: str = ""
    provider_outages: bool = False
    major_only: bool = False


@dataclass(frozen=True)
class GovukPages:
    """GOV.UK pages whose change notes report service issues and their fixes."""

    name: str
    paths: tuple[str, ...]
    dep: str


@dataclass(frozen=True)
class Probe:
    name: str
    url: str
    dep: str
    uk: bool = False
    public: bool = False


@dataclass(frozen=True)
class MastodonTag:
    host: str
    tag: str


@dataclass(frozen=True)
class SocialSources:
    hacker_news_queries: tuple[str, ...] = ()
    bluesky_queries: tuple[str, ...] = ()
    mastodon_tags: tuple[MastodonTag, ...] = ()
    subreddits: tuple[str, ...] = ()


@dataclass(frozen=True)
class Secrets:
    """Values that must never be committed: read from the environment only."""

    ntfy_topic: str | None = None
    ntfy_server: str = "https://ntfy.sh"
    anthropic_api_key: str | None = None
    reddit_client_id: str | None = None
    reddit_client_secret: str | None = None
    bluesky_handle: str | None = None
    bluesky_app_password: str | None = None
    cloudflare_api_token: str | None = None
    healthcheck_url: str | None = None
    github_actions_url: str | None = None

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Secrets:
        env = dict(os.environ) if env is None else env

        def get(key: str) -> str | None:
            value = env.get(key, "").strip()
            return value or None

        server, repo = get("GITHUB_SERVER_URL"), get("GITHUB_REPOSITORY")
        return cls(
            ntfy_topic=get("NTFY_TOPIC"),
            ntfy_server=get("NTFY_SERVER") or "https://ntfy.sh",
            anthropic_api_key=get("ANTHROPIC_API_KEY"),
            reddit_client_id=get("REDDIT_CLIENT_ID"),
            reddit_client_secret=get("REDDIT_CLIENT_SECRET"),
            bluesky_handle=get("BLUESKY_HANDLE"),
            bluesky_app_password=get("BLUESKY_APP_PASSWORD"),
            cloudflare_api_token=get("CLOUDFLARE_API_TOKEN"),
            healthcheck_url=get("HEALTHCHECK_URL"),
            github_actions_url=f"{server}/{repo}/actions" if server and repo else None,
        )


@dataclass(frozen=True)
class Config:
    alerts: AlertSettings = field(default_factory=AlertSettings)
    thresholds: Thresholds = field(default_factory=Thresholds)
    feeds: tuple[FeedSource, ...] = ()
    govuk_pages: tuple[GovukPages, ...] = ()
    probes: tuple[Probe, ...] = ()
    social: SocialSources = field(default_factory=SocialSources)
    secrets: Secrets = field(default_factory=Secrets)

    @property
    def search_names(self) -> frozenset[str]:
        """Names of news searches, shown to readers as the publisher instead."""
        return frozenset(f.name for f in self.feeds if f.kind == "search")

    def feed(self, name: str) -> FeedSource | None:
        return next((f for f in self.feeds if f.name == name), None)


def _section(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key, {})
    if not isinstance(value, dict):
        raise ConfigError(f"[{key}] must be a table")
    return value


def _strings(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where} must be a list of strings")
    return tuple(value)


def _build(cls: type[Any], values: dict[str, Any], where: str) -> Any:
    known = set(cls.__dataclass_fields__)
    unknown = set(values) - known
    if unknown:
        raise ConfigError(f"{where}: unknown setting(s) {', '.join(sorted(unknown))}")
    try:
        return cls(**values)
    except TypeError as e:
        raise ConfigError(f"{where}: {e}") from e


def _feed(raw: dict[str, Any], index: int) -> FeedSource:
    where = f"feeds[{index}] ({raw.get('name', 'unnamed')})"
    for key in ("name", "url", "kind"):
        if not isinstance(raw.get(key), str) or not raw[key]:
            raise ConfigError(f"{where}: '{key}' is required")
    if raw["kind"] not in FEED_KINDS:
        raise ConfigError(f"{where}: kind must be one of {', '.join(sorted(FEED_KINDS))}")
    if raw["kind"] == "status" and not raw.get("dep"):
        raise ConfigError(f"{where}: status feeds need a 'dep' provider key")
    return cast(FeedSource, _build(FeedSource, raw, where))


def load_config(config_dir: Path, env: dict[str, str] | None = None) -> Config:
    """Load settings.toml and sources.toml from config_dir, and secrets from the environment."""
    try:
        settings = tomllib.loads((config_dir / "settings.toml").read_text(encoding="utf-8"))
        sources = tomllib.loads((config_dir / "sources.toml").read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise ConfigError(f"missing configuration file: {e.filename}") from e
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"invalid TOML: {e}") from e

    alerts_raw = _section(settings, "alerts")
    for key in ("watchlist", "mute"):
        if key in alerts_raw:
            alerts_raw[key] = tuple(
                w.strip().lower() for w in _strings(alerts_raw[key], f"alerts.{key}") if w.strip()
            )
    alerts = _build(AlertSettings, alerts_raw, "[alerts]")
    try:
        ZoneInfo(alerts.timezone)
    except Exception as e:
        raise ConfigError(f"[alerts] unknown timezone {alerts.timezone!r}") from e
    thresholds = _build(Thresholds, _section(settings, "thresholds"), "[thresholds]")

    feeds = tuple(_feed(raw, i) for i, raw in enumerate(sources.get("feeds", [])))
    names = [f.name for f in feeds]
    duplicates = {n for n in names if names.count(n) > 1}
    if duplicates:
        raise ConfigError(f"duplicate feed names: {', '.join(sorted(duplicates))}")

    govuk_pages = tuple(
        _build(
            GovukPages,
            {**raw, "paths": _strings(raw.get("paths", []), f"govuk_pages[{i}].paths")},
            f"govuk_pages[{i}]",
        )
        for i, raw in enumerate(sources.get("govuk_pages", []))
    )
    probes = tuple(
        _build(Probe, raw, f"probes[{i}]") for i, raw in enumerate(sources.get("probes", []))
    )
    social_raw = _section(sources, "social")
    social = SocialSources(
        hacker_news_queries=_strings(social_raw.get("hacker_news_queries", []), "social"),
        bluesky_queries=_strings(social_raw.get("bluesky_queries", []), "social"),
        mastodon_tags=tuple(
            _build(MastodonTag, t, "social.mastodon_tags")
            for t in social_raw.get("mastodon_tags", [])
        ),
        subreddits=_strings(social_raw.get("subreddits", []), "social"),
    )
    return Config(
        alerts=alerts,
        thresholds=thresholds,
        feeds=feeds,
        govuk_pages=govuk_pages,
        probes=probes,
        social=social,
        secrets=Secrets.from_env(env),
    )
