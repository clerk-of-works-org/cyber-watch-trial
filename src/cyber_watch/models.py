"""Plain data types passed between modules."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

Kind = Literal["", "resilience"]

# A raw entry from feedparser, or a dict shaped like one.
Entry = Mapping[str, Any]


@dataclass(kw_only=True)
class Item:
    """One candidate story from one source, before it is merged with other coverage."""

    source: str
    title: str
    link: str
    body: str
    score: int
    uk: bool = False
    pub: bool = False
    kev: bool = False
    kind: Kind = ""
    dep: str = ""
    cap: int | None = None


@dataclass(frozen=True)
class Resolution:
    """A provider saying an incident is over."""

    dep: str
    source: str
    title: str
    link: str
    when: int


@dataclass(frozen=True)
class Post:
    """A social post that might be someone reporting a provider problem."""

    id: str
    src: str
    link: str
    text: str
    ts: int | None


@dataclass(frozen=True)
class ProbeResult:
    """One service check: up, slow (with seconds) or failed (with a reason)."""

    ok: bool
    slow_seconds: float | None = None
    reason: str = ""

    @property
    def slow(self) -> bool:
        return self.slow_seconds is not None


@dataclass(frozen=True)
class Notification:
    title: str
    message: str
    priority: int = 3
    tags: tuple[str, ...] = ()
    click: str | None = None
    actions: tuple[tuple[str, str], ...] = ()


@dataclass
class Story:
    """Merged coverage of one event, as stored."""

    id: int
    ts: int
    created: int
    title: str
    link: str
    body: str
    cves: set[str]
    tokens: set[str]
    names: set[str]
    sources: list[str]
    base: int
    uk: bool
    pub: bool
    kev: bool
    status: str
    kind: str
    dep: str
    alerted_at: int | None = None
    alert_sources: int = 0
    escalated: bool = False
    resolved_at: int | None = None

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> Story:
        def words(value: str | None, sep: str = " ") -> set[str]:
            return {w for w in (value or "").split(sep) if w}

        return cls(
            id=row["id"],
            ts=row["ts"],
            created=row["created"] or row["ts"],
            title=row["title"],
            link=row["link"],
            body=row["body"] or "",
            cves=words(row["cves"], ","),
            tokens=words(row["tokens"]),
            names=words(row["names"]),
            sources=list(json.loads(row["sources"])),
            base=row["base"],
            uk=bool(row["uk"]),
            pub=bool(row["pub"]),
            kev=bool(row["kev"]),
            status=row["status"],
            kind=row["kind"] or "",
            dep=row["dep"] or "",
            alerted_at=row["alerted_at"],
            alert_sources=row["alert_sources"] or 0,
            escalated=bool(row["escalated"]),
            resolved_at=row["resolved_at"],
        )

    @property
    def effective(self) -> int:
        """Score plus a small boost when several sources cover the same story."""
        return self.base + min(3, len(self.sources) - 1)


@dataclass
class Fetched:
    """Everything one run fetched. None for a source means it failed this run."""

    feeds: dict[str, list[Entry] | None] = field(default_factory=dict)
    social: dict[str, list[Post] | None] = field(default_factory=dict)
    items: dict[str, list[tuple[str, Item]] | None] = field(default_factory=dict)
    kev: list[dict[str, Any]] | None = field(default_factory=list)
    probes: dict[str, ProbeResult] = field(default_factory=dict)
